//! 재평가(verify) · 그 기록 · 중단된 치료 이어서 하기(resume)(2026-11-17 에 main.rs 에서 옮겼다).

use super::*;

/// 재평가의 분류를 **플러그인 종류로 다시 묶는다** — `scan` 의 종료 코드와 같은 규칙(`complete_enough`)이다.
///
/// `classify` 는 `is_complete()` 를 보므로 점검의 두 면제를 모르고 `Incomplete` 를 준다 — **'루트 전부 없음'**(B-6)과
/// **관리자로도 열리지 않는 폴더**(K2 · 2026-11-18). 고치지 않으면 같은 기계에서 `scan` 은 0, `verify` 는 6 이 된다.
/// 1.24.0 의 첫 구현은 '루트 전부 없음' 도 함께 요구해 K2 의 폴더 갈래가 6 으로 남았다(독립 검토). `classify` 와 SDK 는
/// 건드리지 않는다: 종류를 아는 것은 여기뿐이다. 치료 · 데이터 룰은 `complete_enough` 가 `is_complete` 라 바뀌지 않는다.
pub(super) fn rebind_for_kind(
    outcome: remedy_core::pipeline::VerifyOutcome,
    obs: &Observation,
    kind: Option<PluginKind>,
) -> remedy_core::pipeline::VerifyOutcome {
    use remedy_core::pipeline::VerifyOutcome;
    match outcome {
        VerifyOutcome::Incomplete if complete_enough(obs, kind) => VerifyOutcome::Clean,
        other => other,
    }
}

/// 재수집 + 재평가 (설계-03 §8).
///
/// **경로 확인이 아니다.** "제거한 경로가 여전히 비어 있는가" 만 보면 랜덤
/// 이름을 쓰는 위협 앞에서 무력하다 — 재감염은 다른 이름으로 생기고 원래
/// 경로는 계속 비어 있다.
///
/// # 재부팅 뒤 재평가 예약은 판정을 낸 뒤에 지운다 (설계-03 §8 규칙 2)
///
/// 판정(0 · 2 · 3 · 6)을 낸 재평가만 예약을 쓴 것으로 보고 지운다. 인자 · 룰 · 서명 · 폐기 · 계획 · 검사 · 결과 파일
/// 쓰기에서 판정 전에 멈춘 4 · 5(와 7)는 예약을 그대로 둔다 — 사용법 오류 · 가드 중단이 이 기계를 바꾸지 않는다.
/// 1.37.0 까지는 인자를 해석하기 전에 지웠다('재평가가 어떻게 끝나든 남지 않아야 한다'). 그 걱정은 예약된 회차
/// 자신에게는 없다 — 실행 직전에 OS(RunOnce)와 유닛(`ExecStartPre`)이 이미 지웠으므로 판정 전에 멈춰도 부팅마다 다시
/// 돌지 않는다. 남는 것은 사람이 재부팅 전에 틀리게 부른 `verify` 가 예약을 지우지 않는 일이고, 그 예약은 재부팅 뒤
/// 원래 명령으로 한 번 돈다. 지우지 못한 경고는 판정 글 뒤 · 회차 로그에도 남는다.
pub(super) fn cmd_verify(raw: &[String]) -> Result<End, Failure> {
    let end = verify_once(raw)?;
    clear_scheduled_verify();
    Ok(end)
}

/// [`cmd_verify`] 의 몸통 — 판정을 내면 `Ok`, 판정 전에 멈추면 `Err` 다.
fn verify_once(raw: &[String]) -> Result<End, Failure> {
    let a = parse_args(raw)?;
    // `--run` 은 회차 로그 · 저장된 계획 · 재평가 기록의 파일 이름이 된다 — 쓰기 전에 모양을 본다(입력 오류 4).
    run_shape(&a)?;
    // 이 호출이 다룬 회차는 `--run` 이다 — `--out` 파일 머리의 run_id(이 확인 자신의 것)가 아니다.
    if let Some(run) = a.get("run") {
        crate::status::note_run(run);
    }
    tee::open(
        &state_dir(&a),
        &a.get("run")
            .map(str::to_string)
            .unwrap_or_else(|| format!("verify-{}", std::process::id())),
    );
    banner(None);
    let rule = discover::open_here(a.need("plugin")?, EMBEDDED_ANCHOR)?;
    let m = &rule.manifest;
    warn_unsupported(m);
    // 폐기된 룰로는 다시 판정하지 않는다 — 회차 로그는 이미 열려 거부 사유가 거기에도 남는다.
    revocation_gate(&a, m)?;
    let rules = rule.rules()?;

    // 치료 전 증거. 있으면 "일부만 잔존" 을 가려낼 수 있고, 없으면 재발 여부와
    // 관측 완전성까지만 답한다 — **없는 것을 있는 척하지 않는다.**
    // 기록할 자리를 함께 붙든다. **`--run` 이 있어야 기록이 성립한다** —
    // 어느 치료에 대한 재평가인지가 그 값이고, 없으면 붙일 곳이 없다.
    let recording = a.get("run").map(|r| (state_dir(&a), r.to_string()));
    let baseline = match a.get("run") {
        Some(run) => {
            let state = state_dir(&a);
            let p = remedy_core::apply::plan_path(&state, run);
            let text = std::fs::read_to_string(&p)
                .map_err(|e| {
                    ui().lang.pick(
                        format!(
                            "{}: {e}\n승인된 계획을 찾지 못했습니다. --run 없이 부르면 재발 여부와 관측 완전성만 답합니다.",
                            p.display()
                        ),
                        format!(
                            "{}: {e}\nCould not find the approved plan. Without --run, verify only reports \
                             whether the threat recurred and whether everything could be seen.",
                            p.display()
                        ),
                    )
                })
                .because(Reason::RunNotFound, "saved_plan_missing")?;
            let plan: remedy_sdk::artifact::PlanEnvelope = serde_json::from_str(&text)
                .map_err(|e| format!("{}: {e}", p.display()))
                .because(Reason::RunNotFound, "saved_plan_corrupt")?;
            // 지울 수 없는 자리라 뺀 동작의 증거도 치료 전의 것이다 — 빼면 그 대상이 남아 있어도 '치료 성공' 으로 읽힌다.
            let done = plan.body.actions.iter().flat_map(|x| &x.because);
            let held = plan.body.deferred.iter().flat_map(|x| &x.because);
            done.chain(held).cloned().collect::<Vec<_>>()
        }
        None => Vec::new(),
    };

    let mut meta = RunMeta::now();
    // `--out` 파일 머리의 룰 신원 — 수집 봉투가 싣고 평가가 옮긴다.
    meta.plugins = vec![rule.identity(&rules)];
    scan_started();
    let (_artifacts, scan, unresolved, outcome) =
        tee::with_heartbeat(ui().verbose, tee::Beat::Scan, || {
            remedy_core::pipeline::verify(m, &meta, &rules, &baseline)
        })?;
    if !scan.body.verdicts.is_empty() {
        key_screen::found(m);
    }
    // `scan` · `run` 과 같은 자리에서 말한다 — 재검사가 6 이면 **왜 못 봤는지**(본문
    // 상한 등)가 이 블록에 있다. 재부팅 회차에는 회차 로그가 유일한 화면이다.
    warn_unresolved_extra(&unresolved, m, Some(&scan.body.observation));
    if let Some(out) = a.get("out") {
        write_json(out, &scan).because(Reason::OutputUnwritable, "verify_out")?;
        outln!("{} -> {out}", ui().lang.t("재평가", "Re-evaluation"));
    }
    report_scan(&scan, m);
    // 아래 네 갈래의 점검 문장은 그 룰의 낱말 묶음이다(코어 1.32.0) — 치료의 문장은 그대로다.
    let voice = Voice::of(m);

    use remedy_core::pipeline::VerifyOutcome;
    // 분류를 여기서 한 번 다시 묶는다. 아래 매핑 **앞**이라 기록의 `outcome`
    // 토큰 · `exit_code` · 프로세스 종료 코드 · 네 문구가 한꺼번에 맞는다 —
    // 그 넷이 갈리면 무인 재검사가 받는 유일한 화면인 기록이 자기모순이 된다.
    let outcome = rebind_for_kind(outcome, &scan.body.observation, m.kind);

    // **매핑은 여기 한 번이다** — 기록의 `exit_code` 와 프로세스의 종료 코드 · 상태 파일의 원인이 같은 값에서
    // 나와야 한다. 무인 재검사에서 받는 쪽은 그 기록만 본다.
    let end = match outcome {
        VerifyOutcome::Clean => End::new(Reason::Done, None),
        VerifyOutcome::Partial => End::new(Reason::Partial, Some("evidence_remains")),
        VerifyOutcome::Recurred => End::new(Reason::Found, Some("recurred")),
        VerifyOutcome::Incomplete => unseen_end(&scan.body.observation, m.kind),
    };
    let code = end.code();
    record_verify(recording.as_ref(), m, &scan, &outcome, code, &baseline);

    match outcome {
        VerifyOutcome::Clean => {
            let lang = ui().lang;
            outln!(
                "\n{}",
                match voice.check() {
                    // **점검은 치료하지 않는다.** *"치료 성공"* 은 이 룰이 한 적
                    // 없는 일을 했다고 말하는 것이다 (B-2).
                    Some(w) => lang.t(w.verify_clean.0, w.verify_clean.1),
                    // **받는 사람의 말로** (2026-11-12) — 전에는 *"같은 플러그인이 더 이상 판정하지
                    // 않습니다"* 라 '플러그인' · '판정' 이 고객 화면에 섰다. 하네스(`Invoke-ObsVerify`)가
                    // 읽는 앞 구절 `치료 성공. ` 은 그대로 둔다.
                    None => lang.t(
                        "치료 성공. 같은 검사에서 위협이 다시 나오지 않았습니다.",
                        "Treatment succeeded. The same check no longer finds the threat.",
                    ),
                }
            );
        }
        VerifyOutcome::Partial => {
            // 판정은 서지 않는데 원래 증거의 일부가 남아 있다. 판정 게이트는
            // 독립적인 두 근거의 논리곱이므로, 한쪽만 남은 것은 그 곱이
            // 무너졌다는 뜻이다 — 그래도 남은 것은 남은 것이다.
            let lang = ui().lang;
            errln!(
                "\n{}",
                match voice.check() {
                    Some(w) => lang.t(w.verify_partial.0, w.verify_partial.1),
                    None => lang.t(
                        "부분 치료. 판정은 서지 않으나 원래 증거의 일부가 남아 있습니다.",
                        "Partial treatment. No verdict stands, but some of the original evidence remains.",
                    ),
                }
            );
        }
        VerifyOutcome::Recurred => {
            // **자동으로 다시 치료하지 않는다.** 같은 치료를 반복해도 같은
            // 결과가 나올 가능성이 높고, 재발은 우리가 놓친 지속성 경로가
            // 있다는 신호이므로 사람의 판단이 필요하다 (설계-03 §8).
            let lang = ui().lang;
            let check = voice.check();
            errln!(
                "\n{}",
                match check {
                    // 점검에 *"재발"* 은 없다 — 고친 적이 없으므로 **여전히** 그대로인 것이다.
                    Some(w) => lang.t(w.verify_recurred.0, w.verify_recurred.1),
                    None => lang.t(
                        "재발. 같은 플러그인이 다시 판정했습니다.",
                        "Recurrence. The same plugin reports a threat again.",
                    ),
                }
            );
            // 둘째 줄은 두 점검 묶음이 함께 쓴다 — *적용* 이 '조치를 적용했다' 는 뜻이라 그대로 읽힌다.
            errln!(
                "  {}",
                if check.is_some() {
                    lang.t(
                        "이 룰은 바꾸지 않습니다. 조치가 실제로 적용됐는지 확인한 뒤 다시 점검하십시오.",
                        "This rule changes nothing. Confirm the fix was actually applied, then check again.",
                    )
                } else {
                    lang.t(
                        "자동으로 다시 치료하지 않습니다. 놓친 지속성 경로가 있다는 신호이므로 새 증거를 보고 사람이 판단해야 합니다.",
                        "It is not treated again automatically. This signals a missed persistence path; a person should review the new evidence.",
                    )
                }
            );
        }
        VerifyOutcome::Incomplete => {
            // 판정도 남은 증거도 없지만 **다 보지 못했다** — 무엇을 못 봤는지는 바로
            // 위 '주의' 줄들(`report_scan`)이 말한다. "치료 성공" 을 말하지 않는다
            // (결정 2026-10-26). 재부팅 회차라면 기록에 그 관측이 함께 남는다.
            let lang = ui().lang;
            errln!(
                "\n{}",
                match voice.check() {
                    // 다 **보았다** — 룰이 *확인 필요* 를 선언했다(`verdict.unconfirmed` · 2026-11-09).
                    Some(w) if scan.body.observation.only_unconfirmed() => {
                        lang.t(w.verify_review.0, w.verify_review.1)
                    }
                    Some(w) => lang.t(w.verify_incomplete.0, w.verify_incomplete.1),
                    None => lang.t(
                        "치료를 확인하지 못했습니다. 판정은 서지 않았지만 다 보지 못해 '치료 성공' 을 말할 수 없습니다.",
                        "The treatment could not be confirmed. No verdict stands, but not everything could be seen, so 'treatment succeeded' cannot be declared.",
                    ),
                }
            );
        }
    }
    Ok(end)
}

/// 재평가 결과를 상태 디렉터리에 남긴다 (설계-03 §8).
///
/// # 왜 여기인가
///
/// **재부팅 뒤 예약된 실행에는 사람이 없다.** RunOnce 는 콘솔 없이 돌고, 종료
/// 코드는 그 프로세스와 함께 사라진다. 2026-08-29 실기기 측정에서 그 실행이
/// 실제로 도는 것은 확인했지만 **판정이 무엇이었는지는 어디에서도 알 수 없었다.**
///
/// # 실패해도 종료 코드를 바꾸지 않는다
///
/// 기록하지 못한 것과 판정하지 못한 것은 다르다. 여기서 코드를 바꾸면 무인
/// 배포가 성공한 치료를 실패로 읽는다 (`schedule_verify_if_asked` 와 같은 규칙).
pub(super) fn record_verify(
    where_: Option<&(std::path::PathBuf, String)>,
    m: &remedy_sdk::manifest::PluginManifest,
    scan: &remedy_sdk::artifact::ScanEnvelope,
    outcome: &remedy_core::pipeline::VerifyOutcome,
    code: Code,
    baseline: &[String],
) {
    let Some((state, run_id)) = where_ else {
        return;
    };
    let rec = remedy_core::verify_log::VerifyRecord {
        at: RunMeta::now().created,
        run_id: run_id.clone(),
        plugin_id: m.id.clone(),
        plugin_version: m.version.clone(),
        outcome: outcome.id().into(),
        exit_code: i32::from(code.code()),
        verdicts: scan.body.verdicts.clone(),
        // **왜 그렇게 판정했는가**가 함께 있어야 사람이 다음 판단을 한다.
        // 재발은 자동 재치료 대상이 아니다 (설계-03 §8).
        remaining: scan
            .body
            .evidence
            .iter()
            .filter(|e| baseline.iter().any(|b| b == &e.id))
            .map(|e| e.id.clone())
            .collect(),
        // **다 보지 못했으면 무엇을 못 봤는지도** — 재발 · 잔존과 겹쳐도 싣는다. 온전한
        // 회차의 줄에는 없다(결정 2026-10-26).
        observation: (!scan.body.observation.is_complete()).then(|| scan.body.observation.clone()),
    };
    match remedy_core::verify_log::append(state, &rec) {
        Ok(p) => outln!(
            "{} -> {}",
            ui().lang.t("재평가 기록", "Re-evaluation record"),
            p.display()
        ),
        Err(e) => errln!(
            "{}: {} ({e})",
            ui().lang.t("주의", "Note"),
            ui().lang.t(
                "재평가 결과를 남기지 못했습니다",
                "could not record the re-evaluation result"
            )
        ),
    }
}

/// 저장된 계획을 이어 실행한다. **재스캔하지 않는다** (설계-00 §6).
///
/// 재부팅 뒤에 이것을 부르는 쪽에는 사람이 없다 — 그래서 계획을 인자로 받지
/// 않고 상태 디렉터리에서 찾는다. 새로 스캔하면 환경이 달라 다른 계획이
/// 나오고, 사용자가 승인한 것과 다른 일이 벌어진다 (불변식 P 의 연장).
pub(super) fn cmd_resume(
    raw: &[String],
    integrity: &remedy_core::integrity::SelfIntegrity,
) -> Result<End, Failure> {
    let a = parse_args(raw)?;
    // `--run` 은 회차 로그와 저장된 계획의 파일 이름이 된다 — 쓰기 전에 모양을 본다(입력 오류 4).
    run_shape(&a)?;
    // 이 호출이 다룬 회차 — `--run` 이면 꼴을 본 지금이다(아래 설정 · 저장된 계획에서 멈춰도 싣는다).
    if let Some(run) = a.get("run") {
        crate::status::note_run(run);
    }
    tee::open(
        &state_dir(&a),
        &a.get("run")
            .map(str::to_string)
            .unwrap_or_else(|| format!("resume-{}", std::process::id())),
    );
    banner(None);
    let state = state_dir(&a);
    // 상한은 `--config` 가 있으면 그 값, 없으면 기본값이다 — 계획을 만든 실행이 상한을 바꿨다면 같은
    // `--config` 를 함께 주어야 실행 전 다시 검사를 지난다.
    let mut gate = Gate::new(&a)?;

    let runs: Vec<String> = match a.get("run") {
        Some(r) => vec![r.to_string()],
        None => remedy_core::apply::unfinished_runs(&state)
            .map_err(|e| format!("{}: {e}", state.display()))
            .because(Reason::StateDirError, "journal_list")?,
    };
    // **`--events` 는 한 회차의 줄만 담는다** — `--run` 없이 끝나지 않은 회차 여럿을 이으면 회차마다 파일을 새로 써,
    // 4 · 5 로 멈춘 종료 아래에 앞 회차의 `finished` 가 남아 1 로 읽혔다(1.37.0 까지). 첫 계획을 읽기 전에 멈춘다 —
    // `--yes` · `--dry-run` · `--events -` 와 상관없다. 셈은 아래 루프가 도는 그 목록이다.
    if a.get("run").is_none() && a.get("events").is_some() && runs.len() > 1 {
        let n = runs.len();
        return Err(Failure::new(
            Reason::BadArguments,
            Some("events_needs_run"),
            ui().lang.pick(
                format!(
                    "이어서 할 작업이 {n}개입니다 — --events 옵션은 한 작업의 기록만 담으므로, \
                     작업마다 --run <run_id> 옵션을 주어 따로 부르십시오"
                ),
                format!(
                    "{n} runs are unfinished — --events holds the events of one run only, \
                     so resume each run separately with --run <run_id>"
                ),
            ),
        ));
    }
    if runs.is_empty() {
        // "이어서 수행할 실행이 없습니다" 는 시험이 읽는 문구다.
        outln!(
            "{}",
            ui().lang.t(
                "이어서 수행할 실행이 없습니다.",
                "There is no run to resume."
            )
        );
        return Ok(End::new(Reason::Done, Some("nothing_to_resume")));
    }

    // 회차 여럿을 이으면 가장 큰 번호이고, 원인은 그 번호를 낸 첫 회차의 것이다(번호와 원인이 어긋나지 않게).
    let mut worst: Option<End> = None;
    for run in &runs {
        // 회차 여럿을 이었으면 상태 파일에 run_id 를 싣지 않는다(`status::note_run`).
        crate::status::note_run(run);
        let p = remedy_core::apply::plan_path(&state, run);
        let text = std::fs::read_to_string(&p)
            .map_err(|e| {
                ui().lang.pick(
                    format!(
                        "{}: {e}\n저장된 계획이 없어 이어받을 수 없습니다.",
                        p.display()
                    ),
                    format!(
                        "{}: {e}\nThere is no saved plan, so the run cannot be resumed.",
                        p.display()
                    ),
                )
            })
            .because(Reason::RunNotFound, "saved_plan_missing")?;
        let plan: remedy_sdk::artifact::PlanEnvelope = serde_json::from_str(&text)
            .map_err(|e| format!("{}: {e}", p.display()))
            .because(Reason::RunNotFound, "saved_plan_corrupt")?;
        outln!(
            "\n{}",
            ui().lang.pick(
                format!("이어받습니다: {run}  ({}건)", plan.body.actions.len()),
                format!("Resuming: {run}  ({} action(s))", plan.body.actions.len())
            )
        );
        key_screen::found_by_plan(&plan);
        // 저장된 계획이 **이 회차의 것**이어야 한다 — 다시 검사가 이름을 견준다.
        gate.expect_run = Some(run.clone());
        // 읽기 상한의 차례 — 저장된 계획의 값 → `--plugin` 룰 → 없음(상한을 대야 하는 동작은 5). `apply` 와 달리
        // 계획이 앞선다: 잇는 회차는 그 계획을 지은 룰의 상한으로 끝까지 간다 — 재부팅 예약용으로 준 다른(더 새) 룰의
        // `--plugin` 이나 여러 회차를 잇는 `resume` 이 새 5 를 만들지 않는다. 저장된 계획이 고쳐졌으면 동작 자체가
        // 고쳐진 것이라 룰이 앞서도 막는 것이 없다 — 상태 폴더를 고르는 쪽(`--state-dir`)이 그 폴더를 믿어야 한다.
        gate.ceiling = match Ceiling::of_plan(&plan) {
            Some(saved) => Some(saved),
            None => rule_ceiling(&a)?,
        };
        // 저장된 계획의 봉투 모양이 틀린 것은 JSON 이 깨진 것과 같다 — 이 회차의 기록을 쓸 수 없다(`--config` 같은 준
        // 파일의 입력 오류는 그대로 둔다).
        let end = run_apply(
            &a,
            &plan,
            &gate,
            integrity,
            std::time::Instant::now(),
            Voice::Threat,
            false,
            None,
        )
        .map_err(|f| {
            if f.detail == Some("plan_envelope") {
                f.of_run_record()
            } else {
                f
            }
        })?;
        if worst.is_none_or(|w| end.code().code() > w.code().code()) {
            worst = Some(end);
        }
    }
    // 위에서 회차가 하나도 없으면 돌아갔다 — 여기서는 늘 있다.
    Ok(worst.unwrap_or(End::new(Reason::Done, Some("nothing_to_resume"))))
}
