//! `remedy-net kex` — 서버의 키 교환이 양자 내성 암호(PQC)를 쓰는지 바깥에서 잰다(코어 1.33.0 · 2026-12-05 결정).
//!
//! TLS 는 X25519MLKEM768 을, SSH 는 mlkem768x25519 · sntrup761x25519(와 nistp 하이브리드)를 PQC 로 센다. 서버가
//! 기본으로 고르면 *적용*(0), 고르지 않으면 *미적용*(2 — 지원만 하면 그렇다고 한 줄 더), 답으로 가릴 수 없으면
//! *확인 필요*(6)다. 핸드셰이크를 끝내지 않고 인증서를 받지도 검증하지도 않는다 — 첫 응답만 읽고 닫는다.
//!
//! 차례: 명령줄 검사 → 약관 → (`--ask` 면 주소 묻기) → 결과 폴더 → 점검(따로 도는 스레드) → 화면 · 결과 파일.
//! 앞 단계에서 멈추면 연결도 결과 폴더도 없다. 본체(`remedy`)의 메뉴는 이 명령을 `--ask` 로 띄운다.

mod args;
mod consent;
mod hello;
mod input;
mod judge;
mod names;
mod pace;
mod probe;
pub mod report;
mod scan;
mod ssh;

#[cfg(test)]
mod tests;

use crate::output::{fail, prepare_dir, run_id};
use crate::text::ascii_safe;
use crate::url::policy::{Cancel, RUN_TIMEOUT, SLICE};
use crate::{clock, Outcome};
use pace::{Pacer, CONN_TIMEOUT, MAX_CONNECTIONS};
use probe::Probe;
use remedy_sdk::i18n::Lang;
use report::{Protocol, Report, Target, Verdict};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant, SystemTime};

/// 취소 · 실행 시한 뒤 점검 스레드를 기다리는 시간 — 넘으면 남긴 부분 결과로 보고한다.
const GRACE: Duration = Duration::from_millis(500);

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
    let Some(via) = consent::ask(o.consent, lang, input, out) else {
        let _ = writeln!(
            out,
            "{}",
            lang.t("점검을 취소했습니다.", "Check cancelled.")
        );
        return Outcome::BadInput;
    };
    let accepted_at = SystemTime::now();
    // 약관에 동의한 뒤에 묻는다 — 거절할 사람에게 주소부터 적게 하지 않는다.
    let targets = if o.ask {
        let typed = input::addresses(lang, input, out);
        if typed.is_empty() {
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
        typed
    } else {
        o.targets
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
    run.check(&targets, w, out)
}

impl Run {
    fn check(&self, raw: &[String], w: Wiring, out: &mut dyn Write) -> Outcome {
        let lang = self.lang;
        let pacer = Arc::new(Pacer::with(
            w.interval,
            MAX_CONNECTIONS,
            Instant::now() + RUN_TIMEOUT,
            lang,
        ));
        let total = scan::unique(raw).len();
        let _ = writeln!(out, "{}", ascii_safe(start_line(total, lang)));
        let rx = spawn(raw, &w, &pacer, lang);
        let (shown, finished, interrupted) = watch(&rx, &w.cancel, &pacer, total, lang, out);
        // 점검 스레드가 유예 안에 끝났으면 대상은 다 있지만 멈춘 까닭이 어디에도 없다 — 한계 문장 맨 앞에 싣는다.
        // 유예를 넘긴 실행은 남은 주소마다 까닭에 싣는다.
        let (targets, stop) = match (finished, interrupted) {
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
                unfinished(shown, raw, pacer.partial(), why, lang, out),
                None,
            ),
        };
        self.finish(targets, interrupted.is_some(), stop, &pacer, out)
    }

    /// `stop` 은 한계 문장 맨 앞에 실을 멈춘 까닭이다.
    fn finish(
        &self,
        targets: Vec<Target>,
        interrupted: bool,
        stop: Option<&str>,
        pacer: &Pacer,
        out: &mut dyn Write,
    ) -> Outcome {
        let lang = self.lang;
        let verdict = aggregate(&targets);
        let outcome = outcome_of(verdict);
        let review = !interrupted
            && targets
                .iter()
                .filter(|t| t.verdict == Verdict::ReviewRequired)
                .all(|t| t.answered);
        let mut limitations = limitations(&targets, lang);
        if let Some(why) = stop {
            limitations.insert(0, why.to_string());
        }
        let report = self.report(targets, verdict, interrupted, pacer, &limitations);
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
        match report::save(&self.dir, &report) {
            Ok(path) => {
                let _ = writeln!(out, "{}: {}", lang.t("결과 파일", "Report"), path.display());
                outcome
            }
            Err(_) => fail(
                lang,
                lang.t(
                    "결과 파일을 쓰지 못했습니다.",
                    "could not write the report file.",
                ),
            ),
        }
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
fn spawn(raw: &[String], w: &Wiring, pacer: &Arc<Pacer>, lang: Lang) -> mpsc::Receiver<Msg> {
    let (tx, rx) = mpsc::channel::<Msg>();
    let (probe, pacer, cancel, raw, timeout) = (
        Arc::clone(&w.probe),
        Arc::clone(pacer),
        w.cancel.clone(),
        raw.to_vec(),
        w.timeout,
    );
    std::thread::spawn(move || {
        let scan = scan::Scan {
            probe: &*probe,
            gate: &*pacer,
            cancel: &cancel,
            timeout,
            lang,
        };
        let all = scan.run(&raw, &mut |t| {
            let _ = tx.send(Msg::Done(Box::new(t.clone())));
        });
        let _ = tx.send(Msg::Finished(all));
    });
    rx
}

/// 화면 고리 — 끝낸 대상을 내고, 취소 · 실행 시한이면 잠깐 더 기다린 뒤 멈춘다.
fn watch(
    rx: &mpsc::Receiver<Msg>,
    cancel: &Cancel,
    pacer: &Pacer,
    total: usize,
    lang: Lang,
    out: &mut dyn Write,
) -> (Vec<Target>, Option<Vec<Target>>, Option<&'static str>) {
    let mut shown: Vec<Target> = Vec::new();
    let mut finished = None;
    let mut interrupted: Option<&'static str> = None;
    let mut grace: Option<Instant> = None;
    loop {
        match rx.recv_timeout(SLICE) {
            Ok(Msg::Done(t)) => {
                let _ = write!(
                    out,
                    "{}",
                    ascii_safe(report::render(&t, shown.len() + 1, total, lang))
                );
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

/// 중단된 실행 — 막힌 연결을 기다리지 않는다. 남긴 모양을 싣고, 아무 모양도 없는 주소도 하나씩 싣는다.
fn unfinished(
    shown: Vec<Target>,
    raw: &[String],
    partial: Vec<Target>,
    why: &str,
    lang: Lang,
    out: &mut dyn Write,
) -> Vec<Target> {
    let endpoints = scan::unique(raw);
    let total = endpoints.len();
    // 하다 만 대상은 제 까닭 아래에 멈춘 까닭을 한 줄 더 적고, 손대지 못한 주소는 멈춘 까닭이 곧 까닭이자 보지
    // 못한 것이다(화면은 까닭과 같은 gaps 줄을 다시 세우지 않는다).
    let partial = partial.into_iter().map(|mut t| {
        t.gaps.push(why.to_string());
        t
    });
    let blanks = endpoints.iter().map(|ep| {
        let mut t = scan::blank(ep, lang);
        t.reason = why.to_string();
        t.gaps.push(why.to_string());
        t.action = judge::stopped_action(lang).to_string();
        t
    });
    let mut ts = shown;
    for t in partial.chain(blanks) {
        if ts.iter().any(|s| s.id == t.id) {
            continue;
        }
        let _ = write!(
            out,
            "{}",
            ascii_safe(report::render(&t, ts.len() + 1, total, lang))
        );
        ts.push(t);
    }
    ts
}

fn start_line(total: usize, lang: Lang) -> String {
    lang.pick(
        format!("점검 시작: 주소 {total}개 — 연결은 2초 간격, 연결 하나에 10초까지 기다립니다."),
        format!("Checking {total} address(es) — connections are 2 seconds apart, up to 10 seconds each."),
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

/// 하나라도 미적용이면 미적용, 아니면 하나라도 확인 필요(또는 대상 없음)면 확인 필요, 모두 적용이면 적용.
fn aggregate(targets: &[Target]) -> Verdict {
    if targets.iter().any(|t| t.verdict == Verdict::NotApplied) {
        Verdict::NotApplied
    } else if targets.is_empty() || targets.iter().any(|t| t.verdict == Verdict::ReviewRequired) {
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
            "실행 전체 10분 제한이 지나 점검을 멈췄습니다.",
            "Stopped: the 10-minute limit for the run passed.",
        ));
    }
    None
}

/// 한계 문장 — 화면 끝과 결과 파일에 함께 싣는다. 대상에 그 규약이 있을 때만 그 줄을 낸다.
fn limitations(targets: &[Target], lang: Lang) -> Vec<String> {
    let has = |p: Protocol| targets.iter().any(|t| t.protocol == p);
    let mut v = Vec::new();
    if has(Protocol::Tls) {
        v.push(tls_limitation(lang));
    }
    if has(Protocol::Ssh) {
        v.push(ssh_limitation(lang));
    }
    v.push(log_limitation(lang));
    v.into_iter().map(str::to_string).collect()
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
         \x20 IPv6 는 [주소]:포트 로 적는다. 경로 · 쿼리 · 계정 이름은 받지 않는다.\n\n\
         옵션:\n\
         \x20 --url 주소       점검할 주소. 자리 인자와 함께 모두 50개까지\n\
         \x20 --ask            점검할 주소를 명령줄 대신 물어서 받는다 (remedy 의 메뉴가 이렇게 띄운다)\n\
         \x20 --consent y|n    약관에 미리 답한다(무인 실행). 빼면 묻는다\n\
         \x20 --out-dir 폴더   결과 JSON 을 쓸 폴더 (기본: results)\n\n\
         판정과 종료 코드:\n\
         \x20 0  적용 — 서버가 기본으로 PQC 키 교환을 고른다\n\
         \x20 2  미적용 — 고르지 않는다(지원만 하면 그렇다고 한 줄 더 적는다)\n\
         \x20 6  확인 필요 — 서버의 답으로 가릴 수 없다\n\
         \x20 4  입력 오류 · 동의하지 않음      7  처리 실패\n\
         SSH 의 기본 선택은 기준 클라이언트(OpenSSH 10.x 기본 목록)로 센다. TLS 결과는 가는 길의 가장 가까운 TLS\n\
         종단의 것이다.\n\n\
         지키는 것: 직렬 · 연결 사이 2초 · 주소 하나에 연결 2번까지(SSH 1번) · 실행 전체 100번 · 연결 하나에 10초 ·\n\
         첫 응답 TLS 32 KiB · SSH 64 KiB. 프록시를 쓰지 않는다. --cacert 는 받지 않는다.\n",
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
         \x20 Write IPv6 as [ADDRESS]:PORT. Paths, queries and user names are not accepted.\n\n\
         Options:\n\
         \x20 --url ADDRESS    an address to check; up to 50 together with positional addresses\n\
         \x20 --ask            ask for the addresses instead of taking them from the command line (how remedy's menu starts it)\n\
         \x20 --consent y|n    answer the terms in advance (unattended runs); asked if omitted\n\
         \x20 --out-dir DIR    folder for the JSON result (default: results)\n\n\
         Verdicts and exit codes:\n\
         \x20 0  applied — the server chooses a PQC key exchange by default\n\
         \x20 2  not applied — it does not (one more line says so if it is supported)\n\
         \x20 6  needs review — the server's answer cannot tell\n\
         \x20 4  input error · consent declined      7  processing failure\n\
         For SSH the default choice is counted with the reference client (OpenSSH 10.x default list). A TLS result\n\
         is that of the nearest TLS endpoint on the path.\n\n\
         Limits: serial · 2 seconds between connections · up to 2 connections per address (1 for SSH) · 100 per run ·\n\
         10 seconds per connection · first answer TLS 32 KiB · SSH 64 KiB. No proxy. --cacert is not accepted.\n",
    )
    .to_string()
}
