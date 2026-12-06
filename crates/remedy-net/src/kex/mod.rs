//! `remedy-net kex` — 서버의 키 교환이 양자 내성 암호(PQC)를 쓰는지 바깥에서 잰다(코어 1.33.0 · 2026-12-05 결정).
//!
//! TLS 는 X25519MLKEM768 을, SSH 는 mlkem768x25519 · sntrup761x25519(와 nistp 하이브리드)를 PQC 로 센다. 서버가
//! 기본으로 고르면 *적용*(0), 고르지 않으면 *미적용*(2 — 지원만 하면 그렇다고 한 줄 더), 답으로 가릴 수 없으면
//! *확인 필요*(6)다. 핸드셰이크를 끝내지 않고 인증서를 받지도 검증하지도 않는다 — 첫 응답만 읽고 닫는다.
//!
//! 차례: 명령줄 검사(대역 · 목록 파일을 펼친다) → (대역 · 목록이면 펼친 요약) → 약관 → (`--ask` 면 주소 묻기 →
//! 대역 · 목록이면 펼친 요약 + 확인) → 결과 폴더 → 점검(따로 도는 스레드) → 화면 · 결과 파일 · 결과 표. 앞 단계에서
//! 멈추면 연결도 결과 폴더도 없다. 본체(`remedy`)의 메뉴는 이 명령을 `--ask` 로 띄운다.
//!
//! 대상이 20개를 넘으면 화면을 접는다 — 대상마다 진행 한 줄, 끝에 요약 표와 셈 줄(본체의 *모두 검사* 와 같은 꼴).
//! 20개 이하에서 주소만 적은 실행의 화면은 2차와 같다(결과 표 줄과 공유 주의 줄만 더한다).

mod args;
mod consent;
mod hello;
mod input;
mod judge;
mod names;
mod pace;
mod probe;
mod range;
pub mod report;
mod scan;
mod ssh;

#[cfg(test)]
mod tests;

use crate::output::{fail, prepare_dir, run_id};
use crate::text::ascii_safe;
use crate::url::policy::{Cancel, SLICE};
use crate::{clock, Outcome};
use input::Endpoint;
use pace::{Pacer, CONN_TIMEOUT, MAX_CONNECTIONS, RANGE_CONNECT, RUN_TIMEOUT};
use probe::Probe;
use remedy_sdk::i18n::Lang;
use report::{NoService, Origin, Protocol, Report, Summary, Target, Verdict};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant, SystemTime};

/// 취소 · 실행 시한 뒤 점검 스레드를 기다리는 시간 — 넘으면 남긴 부분 결과로 보고한다.
const GRACE: Duration = Duration::from_millis(500);

/// 이 수를 넘는 실행은 화면을 접는다 — 대상마다 한 줄.
const FOLD: usize = 20;

pub fn run(args: &[String], lang: Lang) -> Outcome {
    let opts = match args::parse(args, lang) {
        Ok(args::Parsed::Help) => {
            crate::out!("{}", ascii_safe(help(lang)));
            return Outcome::Clear;
        }
        Ok(args::Parsed::Run(o)) => o,
        Err(why) => {
            crate::errln!(
                "{}",
                ascii_safe(lang.pick(
                    format!("입력 오류: {why}\n쓰는 법은 'remedy-net kex --help' 로 보십시오."),
                    format!("input error: {why}\nsee 'remedy-net kex --help'."),
                ))
            );
            return Outcome::BadInput;
        }
    };
    let wiring = Wiring {
        probe: Arc::new(probe::Net::system()),
        interval: crate::url::policy::INTERVAL,
        timeout: CONN_TIMEOUT,
        range_connect: RANGE_CONNECT,
        cancel: Cancel::default(),
        arm: true,
    };
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    execute(opts, lang, wiring, &mut stdin.lock(), &mut out)
}

/// 점검이 쓰는 바깥 — 시험은 가짜 탐침 · 간격 0 을 넣는다.
struct Wiring {
    probe: Arc<dyn Probe>,
    interval: Duration,
    timeout: Duration,
    /// 대역에서 펼친 주소의 연결 맺기 시한.
    range_connect: Duration,
    cancel: Cancel,
    /// 참이면 결과 폴더를 만든 뒤에 Ctrl+C 를 `cancel` 에 잇는다 — 약관을 묻는 동안의 Ctrl+C 는 프로그램을
    /// 그대로 끝낸다.
    arm: bool,
}

enum Msg {
    Done(Box<Target>),
    Finished(Vec<Target>),
}

/// 약관을 지난 한 번의 실행이 결과에 싣는 것.
struct Run {
    via: consent::Via,
    accepted_at: SystemTime,
    started: SystemTime,
    dir: PathBuf,
    lang: Lang,
}

fn execute(
    o: args::Options,
    lang: Lang,
    w: Wiring,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Outcome {
    // 명령줄의 대역 · 목록은 약관 앞에 펼친 요약을 낸다 — 약관의 답(`--consent y` 포함)이 그 대상의 확인이다.
    if !o.ask && o.plan.expanded() {
        let _ = writeln!(out, "{}", ascii_safe(o.plan.summary(lang)));
    }
    let Some(via) = consent::ask(o.consent, lang, input, out) else {
        let _ = writeln!(out, "{}", cancelled(lang));
        return Outcome::BadInput;
    };
    let accepted_at = SystemTime::now();
    // 약관에 동의한 뒤에 묻는다 — 거절할 사람에게 주소부터 적게 하지 않는다.
    let plan = if o.ask {
        let plan = input::addresses(lang, input, out);
        if plan.is_empty() {
            let _ = writeln!(
                out,
                "{}",
                lang.t(
                    "점검할 주소를 받지 못해 아무것도 점검하지 않았습니다.",
                    "No address was given, so nothing was checked."
                )
            );
            return Outcome::BadInput;
        }
        // 대역 · 목록이 든 실행은 펼친 대상을 보이고 한 번 더 묻는다 — 동의한 서버들을 보기 전에 연결하지 않는다.
        if plan.expanded() && !confirm(&plan, lang, input, out) {
            let _ = writeln!(out, "{}", cancelled(lang));
            return Outcome::BadInput;
        }
        plan
    } else {
        o.plan
    };
    let dir = match prepare_dir(Path::new(&o.out_dir), lang) {
        Ok(d) => d,
        Err(why) => return fail(lang, why),
    };
    if w.arm {
        let c = w.cancel.clone();
        let _ = ctrlc::set_handler(move || c.set());
    }
    let run = Run {
        via,
        accepted_at,
        started: SystemTime::now(),
        dir,
        lang,
    };
    run.check(plan.targets, w, out)
}

fn cancelled(lang: Lang) -> &'static str {
    lang.t("점검을 취소했습니다.", "Check cancelled.")
}

/// `--ask` 에서 대역 · 목록을 받았다 — 펼친 요약을 내고 [y/n] 을 받는다. y 만 확인이다(EOF 는 아니다).
fn confirm(plan: &input::Plan, lang: Lang, input: &mut dyn BufRead, out: &mut dyn Write) -> bool {
    let prompt = lang.t(
        "위 대상에 연결해 점검하시겠습니까? [y/n]: ",
        "Connect to the targets above and check them? [y/n]: ",
    );
    crate::consent::ask(&plan.summary(lang), prompt, None, lang, input, out).is_some()
}

impl Run {
    fn check(&self, targets: Vec<Endpoint>, w: Wiring, out: &mut dyn Write) -> Outcome {
        let lang = self.lang;
        // 상한은 검사하는 자리(인자 · 묻기)가 지킨다 — 넘는 목록이 여기 오면 자르지 않고 처리 실패다.
        if !scan::within_cap(&targets) {
            return fail(
                lang,
                lang.t(
                    "점검할 대상이 상한(512개)을 넘었습니다.",
                    "there are more targets than the limit (512).",
                ),
            );
        }
        let pacer = Arc::new(Pacer::with(
            w.interval,
            MAX_CONNECTIONS,
            Instant::now() + RUN_TIMEOUT,
            lang,
        ));
        let total = targets.len();
        let has_range = targets.iter().any(|t| t.source.is_range());
        let fold = total > FOLD;
        let _ = writeln!(out, "{}", ascii_safe(start_line(total, has_range, lang)));
        if fold {
            let _ = writeln!(out, "{}", ascii_safe(fold_line(lang).to_string()));
        }
        let rx = spawn(&targets, &w, &pacer, lang);
        let screen = Screen { total, fold, lang };
        let (shown, finished, interrupted) = watch(&rx, &w.cancel, &pacer, &screen, out);
        // 점검 스레드가 유예 안에 끝났으면 대상은 다 있지만 멈춘 까닭이 어디에도 없다 — 한계 문장 맨 앞에 싣는다.
        // 유예를 넘긴 실행은 남은 주소마다 까닭에 싣는다.
        let (results, stop) = match (finished, interrupted) {
            (Some(all), why) => (all, why),
            (None, None) => {
                return fail(
                    lang,
                    lang.t(
                        "점검이 끝나기 전에 멈췄습니다.",
                        "the check stopped before it finished.",
                    ),
                )
            }
            (None, Some(why)) => (
                unfinished(shown, &targets, pacer.partial(), why, &screen, out),
                None,
            ),
        };
        self.finish(results, interrupted.is_some(), stop, &pacer, out)
    }

    /// `stop` 은 한계 문장 맨 앞에 실을 멈춘 까닭이다. 접힌 실행 · 대역 · 목록이 든 실행은 셈 줄을 낸다(주소만 적은
    /// 20개 이하 실행의 화면은 2차 그대로).
    fn finish(
        &self,
        targets: Vec<Target>,
        interrupted: bool,
        stop: Option<&str>,
        pacer: &Pacer,
        out: &mut dyn Write,
    ) -> Outcome {
        let lang = self.lang;
        let fold = targets.len() > FOLD;
        let counts = fold || targets.iter().any(|t| t.origin != Origin::Typed);
        let verdict = aggregate(&targets);
        let outcome = outcome_of(verdict);
        // 서비스 없음은 판정에서 뺀다 — 남은 대상이 없으면 '다 보지 못해' 다.
        let judged: Vec<&Target> = targets.iter().filter(|t| t.no_service.is_none()).collect();
        let review = !interrupted
            && !judged.is_empty()
            && judged
                .iter()
                .filter(|t| t.verdict == Verdict::ReviewRequired)
                .all(|t| t.answered);
        let mut limitations = limitations(&targets, lang);
        if let Some(why) = stop {
            limitations.insert(0, why.to_string());
        }
        if fold {
            let _ = writeln!(out);
            let _ = write!(out, "{}", ascii_safe(report::table(&targets, lang)));
        }
        let report = self.report(targets, verdict, interrupted, pacer, &limitations);
        if counts {
            let _ = writeln!(out);
            let _ = writeln!(out, "{}", ascii_safe(report.summary.line(lang)));
        }
        let _ = writeln!(out);
        for line in &limitations {
            let _ = writeln!(out, "{}", ascii_safe(line.clone()));
        }
        let line = remedy_report::result_line_for(
            outcome.exit(),
            0,
            lang,
            remedy_report::Voice::Adoption,
            review,
        );
        let _ = writeln!(out, "{}", ascii_safe(line));
        match self.save(&report, out) {
            Ok(()) => outcome,
            Err(why) => fail(lang, why),
        }
    }

    /// 결과 표를 먼저, 결과 파일을 나중에 쓴다 — 결과 파일이 남은 실행은 그 파일의 종료 코드가 프로세스의 종료 코드다
    /// (쓰기 실패의 7 은 2차처럼 결과 파일이 없다는 뜻). 결과 파일을 쓰지 못하면 먼저 쓴 결과 표도 지운다. 둘 다 쓴
    /// 뒤에 두 경로와 공유 주의를 낸다.
    fn save(&self, report: &Report, out: &mut dyn Write) -> Result<(), &'static str> {
        let lang = self.lang;
        let csv = report::save_table(&self.dir, report, lang).map_err(|_| {
            lang.t(
                "결과 표를 쓰지 못했습니다.",
                "could not write the result table.",
            )
        })?;
        let json = match report::save(&self.dir, report) {
            Ok(path) => path,
            Err(_) => {
                let _ = std::fs::remove_file(&csv);
                return Err(lang.t(
                    "결과 파일을 쓰지 못했습니다.",
                    "could not write the report file.",
                ));
            }
        };
        let _ = writeln!(out, "{}: {}", lang.t("결과 파일", "Report"), json.display());
        let _ = writeln!(out, "{}: {}", lang.t("결과 표", "Table"), csv.display());
        let _ = writeln!(out, "{}", ascii_safe(share_line(lang).to_string()));
        Ok(())
    }

    fn report(
        &self,
        targets: Vec<Target>,
        verdict: Verdict,
        interrupted: bool,
        pacer: &Pacer,
        limitations: &[String],
    ) -> Report {
        let owned = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        Report {
            schema_version: report::SCHEMA_VERSION,
            tool: report::Tool {
                name: "remedy-net".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            },
            command: "kex".to_string(),
            run_id: run_id(self.started),
            language: self.lang.id().to_string(),
            started_at: clock::rfc3339(self.started),
            finished_at: clock::rfc3339(SystemTime::now()),
            consent: report::Consent {
                terms_version: consent::TERMS_VERSION.to_string(),
                accepted_at: clock::rfc3339(self.accepted_at),
                via: self.via.as_str().to_string(),
            },
            basis: report::Basis {
                tls_applied: vec![names::group_name(names::X25519MLKEM768)],
                ssh_applied: owned(&names::SSH_PQ),
                ssh_reference: names::OPENSSH_REFERENCE.to_string(),
                ssh_reference_kex: owned(&names::OPENSSH_10_KEX),
            },
            verdict,
            exit_code: outcome_of(verdict).exit().code(),
            interrupted,
            summary: Summary::of(&targets),
            targets,
            usage: report::Usage {
                connections: pacer.connections(),
                stops: pacer.stops(),
            },
            limitations: limitations.to_vec(),
        }
    }
}

/// 점검 스레드를 띄운다 — 끝낸 대상마다 `Done`, 끝에 `Finished`.
fn spawn(targets: &[Endpoint], w: &Wiring, pacer: &Arc<Pacer>, lang: Lang) -> mpsc::Receiver<Msg> {
    let (tx, rx) = mpsc::channel::<Msg>();
    let (probe, pacer, cancel, targets, timeout, range_connect) = (
        Arc::clone(&w.probe),
        Arc::clone(pacer),
        w.cancel.clone(),
        targets.to_vec(),
        w.timeout,
        w.range_connect,
    );
    std::thread::spawn(move || {
        let scan = scan::Scan {
            probe: &*probe,
            gate: &*pacer,
            cancel: &cancel,
            timeout,
            range_connect,
            lang,
        };
        let all = scan.run(&targets, &mut |t| {
            let _ = tx.send(Msg::Done(Box::new(t.clone())));
        });
        let _ = tx.send(Msg::Finished(all));
    });
    rx
}

/// 화면의 꼴 — 접힌 실행은 대상마다 진행 한 줄, 아니면 대상마다 한 덩이.
struct Screen {
    total: usize,
    fold: bool,
    lang: Lang,
}

impl Screen {
    fn show(&self, t: &Target, n: usize) -> String {
        let s = if self.fold {
            report::progress(t, n, self.total, self.lang)
        } else {
            report::render(t, n, self.total, self.lang)
        };
        ascii_safe(s)
    }
}

/// 화면 고리 — 끝낸 대상을 내고, 취소 · 실행 시한이면 잠깐 더 기다린 뒤 멈춘다.
fn watch(
    rx: &mpsc::Receiver<Msg>,
    cancel: &Cancel,
    pacer: &Pacer,
    screen: &Screen,
    out: &mut dyn Write,
) -> (Vec<Target>, Option<Vec<Target>>, Option<&'static str>) {
    let lang = screen.lang;
    let mut shown: Vec<Target> = Vec::new();
    let mut finished = None;
    let mut interrupted: Option<&'static str> = None;
    let mut grace: Option<Instant> = None;
    loop {
        match rx.recv_timeout(SLICE) {
            Ok(Msg::Done(t)) => {
                let _ = write!(out, "{}", screen.show(&t, shown.len() + 1));
                shown.push(*t);
            }
            Ok(Msg::Finished(all)) => {
                finished = Some(all);
                break;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        if interrupted.is_none() {
            interrupted = stop_reason(cancel, pacer.run_deadline(), lang);
            if interrupted.is_some() {
                grace = Some(Instant::now() + GRACE);
            }
        }
        if grace.is_some_and(|g| Instant::now() >= g) {
            break;
        }
    }
    // 점검 스레드가 취소 뒤 유예보다 먼저 끝나 위 줄에 닿지 못했어도, 멈춘 실행은 멈췄다고 적는다.
    if interrupted.is_none() {
        interrupted = stop_reason(cancel, pacer.run_deadline(), lang);
    }
    (shown, finished, interrupted)
}

/// 중단된 실행 — 막힌 연결을 기다리지 않는다. 남긴 모양을 싣고, 아무 모양도 없는 주소도 하나씩 싣는다. 접힌
/// 화면에서는 손대지 못한 주소를 한 줄로 묶는다(512개가 멈춰도 화면이 길어지지 않게).
fn unfinished(
    shown: Vec<Target>,
    targets: &[Endpoint],
    partial: Vec<Target>,
    why: &str,
    screen: &Screen,
    out: &mut dyn Write,
) -> Vec<Target> {
    let lang = screen.lang;
    // 하다 만 대상은 제 까닭 아래에 멈춘 까닭을 한 줄 더 적고, 손대지 못한 주소는 멈춘 까닭이 곧 까닭이자 보지
    // 못한 것이다(화면은 까닭과 같은 gaps 줄을 다시 세우지 않는다).
    let partial = partial.into_iter().map(|mut t| {
        t.gaps.push(why.to_string());
        (t, false)
    });
    let blanks = targets.iter().map(|ep| {
        let mut t = scan::blank(ep, lang);
        t.reason = why.to_string();
        t.gaps.push(why.to_string());
        t.action = judge::stopped_action(lang).to_string();
        (t, true)
    });
    let mut ts = shown;
    let mut untouched: Option<(usize, usize)> = None;
    for (t, blank) in partial.chain(blanks) {
        if ts.iter().any(|s| s.id == t.id) {
            continue;
        }
        let n = ts.len() + 1;
        if screen.fold && blank {
            untouched = Some((untouched.map_or(n, |(a, _)| a), n));
        } else {
            let _ = write!(out, "{}", screen.show(&t, n));
        }
        ts.push(t);
    }
    if let Some((a, b)) = untouched {
        let _ = writeln!(
            out,
            "{}",
            ascii_safe(untouched_line(a, b, screen.total, why, lang))
        );
    }
    ts
}

/// 접힌 화면에서 손대지 못한 주소를 묶은 한 줄.
fn untouched_line(a: usize, b: usize, total: usize, why: &str, lang: Lang) -> String {
    let span = if a == b {
        format!("{a}")
    } else {
        format!("{a}-{b}")
    };
    lang.pick(
        format!("[{span}/{total}] 점검하지 못함 — {why}"),
        format!("[{span}/{total}] not checked — {why}"),
    )
}

fn start_line(total: usize, has_range: bool, lang: Lang) -> String {
    if has_range {
        return lang.pick(
            format!("점검 시작: 대상 {total}개 — 연결은 2초 간격, 연결 하나에 10초(대역 주소는 연결 맺기 3초)까지 기다립니다."),
            format!("Checking {total} target(s) — connections are 2 seconds apart, up to 10 seconds each (3 seconds to connect for range addresses)."),
        );
    }
    lang.pick(
        format!("점검 시작: 주소 {total}개 — 연결은 2초 간격, 연결 하나에 10초까지 기다립니다."),
        format!("Checking {total} address(es) — connections are 2 seconds apart, up to 10 seconds each."),
    )
}

fn fold_line(lang: Lang) -> &'static str {
    lang.t(
        "대상이 20개를 넘어 대상마다 한 줄로 적습니다 — 모든 대상은 결과 파일에, 서비스 없음을 뺀 대상은 결과 표에 있습니다.",
        "More than 20 targets, so one line each — every target is in the report; all but no-service targets are in the table.",
    )
}

/// 결과 표 아래의 공유 주의 — 약관 5항과 같은 뜻.
fn share_line(lang: Lang) -> &'static str {
    lang.t(
        "결과 표는 보기용입니다 — 내부 서버 목록이 들어 있으니 공유하기 전에 확인하십시오.",
        "The table is for viewing — it lists internal servers, so review it before sharing.",
    )
}

/// 판정의 종료 코드 — 숫자는 본체의 표([`Outcome::exit`])에서 온다.
fn outcome_of(verdict: Verdict) -> Outcome {
    match verdict {
        Verdict::Applied => Outcome::Clear,
        Verdict::NotApplied => Outcome::Vulnerable,
        Verdict::ReviewRequired => Outcome::Review,
    }
}

/// 서비스 없음을 뺀 대상으로 — 하나라도 미적용이면 미적용, 아니면 하나라도 확인 필요(또는 남은 대상 없음)면 확인
/// 필요, 모두 적용이면 적용.
fn aggregate(targets: &[Target]) -> Verdict {
    let judged = || targets.iter().filter(|t| t.no_service.is_none());
    if judged().any(|t| t.verdict == Verdict::NotApplied) {
        Verdict::NotApplied
    } else if judged().next().is_none() || judged().any(|t| t.verdict == Verdict::ReviewRequired) {
        Verdict::ReviewRequired
    } else {
        Verdict::Applied
    }
}

/// 멈춘 까닭 — 사용자의 취소(Ctrl+C) 또는 실행 시한. 시한이면 취소를 켜 점검 스레드도 멈추게 한다.
fn stop_reason(cancel: &Cancel, run_deadline: Instant, lang: Lang) -> Option<&'static str> {
    if cancel.is_set() {
        return Some(lang.t(
            "사용자가 취소해 점검을 멈췄습니다.",
            "Stopped: cancelled by the user.",
        ));
    }
    if Instant::now() >= run_deadline {
        cancel.set();
        return Some(lang.t(
            "실행 전체 35분 제한이 지나 점검을 멈췄습니다.",
            "Stopped: the 35-minute limit for the run passed.",
        ));
    }
    None
}

/// 한계 문장 — 화면 끝과 결과 파일에 함께 싣는다. 판정에 든 대상에 그 규약이 있을 때만 그 줄을 낸다. 응답하지
/// 않은 대역 주소가 있으면 그것을 판정에 넣지 않았다고 밝힌다.
fn limitations(targets: &[Target], lang: Lang) -> Vec<String> {
    let has = |p: Protocol| {
        targets
            .iter()
            .any(|t| t.protocol == p && t.no_service.is_none())
    };
    let mut v = Vec::new();
    if has(Protocol::Tls) {
        v.push(tls_limitation(lang));
    }
    if has(Protocol::Ssh) {
        v.push(ssh_limitation(lang));
    }
    if targets
        .iter()
        .any(|t| t.no_service == Some(NoService::NoAnswer))
    {
        v.push(no_answer_limitation(lang));
    }
    v.push(log_limitation(lang));
    v.into_iter().map(str::to_string).collect()
}

fn no_answer_limitation(lang: Lang) -> &'static str {
    lang.t(
        "응답하지 않은 대역 주소는 서버가 없거나 방화벽 · 보안 장비가 막았을 수 있어 판정에 넣지 않았습니다.",
        "Range addresses that did not answer may have no server or may be blocked by a firewall or security device, so they were left out of the verdict.",
    )
}

fn tls_limitation(lang: Lang) -> &'static str {
    lang.t(
        "TLS 결과는 이 PC 에서 그 주소로 가는 길의 가장 가까운 TLS 종단(CDN · 부하 분산기 · 사내 가로채기 장비)이 고른 것이고, 상대를 인증하지 않았습니다.",
        "A TLS result is what the nearest TLS endpoint on the path from this PC to that address chose (CDN, load balancer, inspection device); the peer was not authenticated.",
    )
}

fn ssh_limitation(lang: Lang) -> &'static str {
    lang.t(
        "SSH 의 적용 여부는 기준 클라이언트(OpenSSH 10.x 기본 목록)가 그 서버와 맺을 키 교환으로 셉니다. 다른 클라이언트는 다른 것을 고를 수 있습니다.",
        "For SSH, applied means the reference client (OpenSSH 10.x default list) would agree on a PQC key exchange with that server; other clients may agree on something else.",
    )
}

fn log_limitation(lang: Lang) -> &'static str {
    lang.t(
        "핸드셰이크를 끝내지 않고 첫 응답만 읽고 닫지만, 연결은 서버 접속 기록에 남을 수 있습니다.",
        "The handshake is never completed and only the first answer is read, but the connections may still appear in the server's logs.",
    )
}

/// `remedy-net kex --help`. 명령 설명은 본체의 도움말처럼 해라체다.
pub fn help(lang: Lang) -> String {
    lang.t(
        "쓰는 법: remedy-net kex 주소 [주소 ...] [옵션]\n\n\
         서버의 키 교환이 양자 내성 암호(PQC)를 쓰는지 바깥에서 잰다. TLS 는 X25519MLKEM768, SSH 는 mlkem768x25519 ·\n\
         sntrup761x25519 (와 nistp 하이브리드)를 PQC 로 센다. TLS 는 키 교환 제안을 두 번까지(보통 클라이언트 꼴 →\n\
         X25519MLKEM768 만) 보내 서버의 첫 응답만 읽고, SSH 는 서버의 키 교환 목록(KEXINIT)을 읽고 닫는다 —\n\
         핸드셰이크를 끝내지 않고 인증서를 받지도 검증하지도 않는다.\n\n\
         주소:\n\
         \x20 https://호스트[:포트]   TLS (기본 443)\n\
         \x20 호스트[:포트]           TLS (기본 443)\n\
         \x20 ssh://호스트[:포트]     SSH (기본 22)\n\
         \x20 대역[:포트]             TLS — IPv4 사설 대역(10/8 · 172.16/12 · 192.168/16)과 127/8 (예: 10.0.0.0/24)\n\
         \x20 ssh://대역[:포트]       SSH — 같은 대역 (예: ssh://10.0.0.0/24:2222)\n\
         \x20 @목록파일               한 줄에 주소나 대역 하나 · '#' 뒤는 주석 (PowerShell 에서는 '@hosts.txt' 처럼\n\
         \x20                         따옴표로 감싼다)\n\
         \x20 IPv6 는 [주소]:포트 로 적는다. 경로 · 쿼리 · 계정 이름은 받지 않는다. 대역은 첫 주소로 적고(네트워크 ·\n\
         \x20 브로드캐스트 주소는 빼고 펼친다), 대역에는 프린터 포트 9100-9107 을 붙이지 못한다. 대역 · 목록은 연결\n\
         \x20 전에 펼친 대상을 보인다.\n\n\
         옵션:\n\
         \x20 --url 주소       점검할 주소. 자리 인자와 함께, 펼친 대상까지 모두 512개까지\n\
         \x20 --ask            점검할 주소를 명령줄 대신 물어서 받는다 (remedy 의 메뉴가 이렇게 띄운다)\n\
         \x20 --consent y|n    약관에 미리 답한다(무인 실행). 빼면 묻는다\n\
         \x20 --out-dir 폴더   결과 JSON 과 결과 표(CSV)를 쓸 폴더 (기본: results)\n\n\
         판정과 종료 코드:\n\
         \x20 0  적용 — 서버가 기본으로 PQC 키 교환을 고른다\n\
         \x20 2  미적용 — 고르지 않는다(지원만 하면 그렇다고 한 줄 더 적는다)\n\
         \x20 6  확인 필요 — 서버의 답으로 가릴 수 없다\n\
         \x20 4  입력 오류 · 동의하지 않음      7  처리 실패\n\
         SSH 의 기본 선택은 기준 클라이언트(OpenSSH 10.x 기본 목록)로 센다. TLS 결과는 가는 길의 가장 가까운 TLS\n\
         종단의 것이다. 대역에서 펼친 주소가 연결을 맺지 못하면(닫힘 · 응답 없음) 서비스 없음으로 따로 세고\n\
         판정에 넣지 않는다.\n\n\
         지키는 것: 직렬 · 연결 사이 2초 · 주소 하나에 연결 2번까지(SSH 1번) · 실행 전체 1,024번 · 연결 하나에 10초\n\
         (대역 주소는 연결 맺기 3초) · 실행 전체 35분 · 첫 응답 TLS 32 KiB · SSH 64 KiB. 프록시를 쓰지 않는다.\n\
         --cacert 는 받지 않는다.\n",
        "Usage: remedy-net kex ADDRESS [ADDRESS ...] [options]\n\n\
         Measures from outside whether a server's key exchange uses post-quantum cryptography (PQC). For TLS,\n\
         X25519MLKEM768 counts as PQC; for SSH, mlkem768x25519 · sntrup761x25519 (and the nistp hybrids). For TLS it\n\
         sends up to two key-exchange offers (typical client, then X25519MLKEM768 only) and reads only the server's\n\
         first answer; for SSH it reads the server's key exchange list (KEXINIT) and closes — no handshake is\n\
         completed and no certificate is received or verified.\n\n\
         Addresses:\n\
         \x20 https://HOST[:PORT]     TLS (default 443)\n\
         \x20 HOST[:PORT]             TLS (default 443)\n\
         \x20 ssh://HOST[:PORT]       SSH (default 22)\n\
         \x20 RANGE[:PORT]            TLS — IPv4 private ranges (10/8 · 172.16/12 · 192.168/16) and 127/8 (e.g. 10.0.0.0/24)\n\
         \x20 ssh://RANGE[:PORT]      SSH — the same ranges (e.g. ssh://10.0.0.0/24:2222)\n\
         \x20 @LISTFILE               one address or range per line · '#' starts a comment (in PowerShell quote it,\n\
         \x20                         like '@hosts.txt')\n\
         \x20 Write IPv6 as [ADDRESS]:PORT. Paths, queries and user names are not accepted. Write a range from its\n\
         \x20 first address (the network and broadcast addresses are left out); a range cannot take printer\n\
         \x20 ports 9100-9107. Ranges and lists show the expanded targets before connecting.\n\n\
         Options:\n\
         \x20 --url ADDRESS    an address to check; up to 512 targets together with positional ones, counting expanded ones\n\
         \x20 --ask            ask for the addresses instead of taking them from the command line (how remedy's menu starts it)\n\
         \x20 --consent y|n    answer the terms in advance (unattended runs); asked if omitted\n\
         \x20 --out-dir DIR    folder for the JSON result and the CSV table (default: results)\n\n\
         Verdicts and exit codes:\n\
         \x20 0  applied — the server chooses a PQC key exchange by default\n\
         \x20 2  not applied — it does not (one more line says so if it is supported)\n\
         \x20 6  needs review — the server's answer cannot tell\n\
         \x20 4  input error · consent declined      7  processing failure\n\
         For SSH the default choice is counted with the reference client (OpenSSH 10.x default list). A TLS result\n\
         is that of the nearest TLS endpoint on the path. A range address that cannot be connected to (closed · no\n\
         answer) is counted separately as no service and left out of the verdict.\n\n\
         Limits: serial · 2 seconds between connections · up to 2 connections per address (1 for SSH) · 1,024 per run ·\n\
         10 seconds per connection (3 seconds to connect for range addresses) · 35 minutes per run · first answer\n\
         TLS 32 KiB · SSH 64 KiB. No proxy. --cacert is not accepted.\n",
    )
    .to_string()
}
