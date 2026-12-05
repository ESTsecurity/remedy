//! 주소를 적은 차례대로 하나씩 — 중복은 한 번, 50개까지. TLS 는 연결 1(보통 클라이언트 꼴)에서 고전 그룹을
//! 고르면 연결 2(X25519MLKEM768 만)를 한 번 더 하고, SSH 는 연결 한 번이다.
//!
//! 시간 안에 답하지 않은 서버와 지금은 연결을 받지 않는다고 답한 SSH 서버에는 **더 연결하지 않는다** —
//! 규약 · 포트가 달라도, 이름이 달라도 연결한 IP 가 같으면 같은 서버다(url 과 같은 [`Stopped`]). 끊김 · RST ·
//! 경보는 TLS 의 정상적인 거절일 수 있어 멈추지 않는다.

use super::hello::{Answer, Offer};
use super::input::{Endpoint, Proto};
use super::judge::{self, Judgement, TlsStep, Why, Wire};
use super::pace::{Gate, MAX_TARGETS};
use super::probe::{Fault, Probe};
use super::report::{Exchange, Protocol, Target, Verdict, MAX_SERVER_KEX};
use super::ssh::SshAnswer;
use crate::url::input::canonical;
use crate::url::policy::{Cancel, Halt};
use crate::url::stop::Stopped;
use crate::url::wire::Failure;
use remedy_sdk::i18n::Lang;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub(crate) struct Scan<'a> {
    pub(crate) probe: &'a dyn Probe,
    pub(crate) gate: &'a dyn Gate,
    pub(crate) cancel: &'a Cancel,
    /// 연결 하나의 시한 — 관문 앞에서 정한다(간격 기다림 · 이름 풀이를 포함한다).
    pub(crate) timeout: Duration,
    pub(crate) lang: Lang,
}

/// 연결 하나의 결과 — 관문에서 멈췄으면 `Err(halt)`.
type Dialed<T> = Result<Result<T, Fault>, Halt>;

/// 시한과 '연결했다' 알림을 받아 연결 한 번을 하는 것.
type Call<'a, T> = dyn Fn(Instant, &mut dyn FnMut(IpAddr) -> bool) -> Result<T, Fault> + 'a;

impl Scan<'_> {
    /// 중복을 뺀 차례로 하나씩 — 끝낸 대상마다 `done`. 50개 상한은 부르는 쪽(인자 · 묻기)도 지킨다.
    pub(crate) fn run(&self, raw: &[String], done: &mut dyn FnMut(&Target)) -> Vec<Target> {
        let mut stopped = Stopped::default();
        let mut targets = Vec::new();
        for ep in unique(raw) {
            let t = self.one(&ep, &mut stopped);
            done(&t);
            targets.push(t);
        }
        targets
    }

    fn one(&self, ep: &Endpoint, stopped: &mut Stopped) -> Target {
        let mut t = blank(ep, self.lang);
        let host = ep.server_host();
        let j = if let Some(sentence) = stopped.reason(&host) {
            Judgement::unchecked(Why::Skipped { sentence })
        } else if self.cancel.is_set() {
            Judgement::fault(Fault::Wire(Failure::Cancelled), wire(ep))
        } else {
            match ep.proto {
                Proto::Tls => self.tls(ep, &host, &mut t, stopped),
                Proto::Ssh => self.ssh(ep, &host, &mut t, stopped),
            }
        };
        apply(&mut t, &j, self.lang);
        self.gate.record(&t);
        t
    }

    /// 관문을 지나 연결 한 번 — 상대 IP 를 적고, 이미 멈춘 서버의 IP 면 아무것도 보내지 않게 한다.
    fn dial<T>(
        &self,
        host: &str,
        t: &mut Target,
        stopped: &mut Stopped,
        call: &Call<'_, T>,
    ) -> Dialed<T> {
        let deadline = Instant::now() + self.timeout;
        if let Err(halt) = self.gate.before_connect(deadline, self.cancel) {
            if halt.stops_server() {
                // 서버가 아니라 관문이 멈췄다 — 같은 서버의 뒤 주소에도 그 까닭(예: 실행 10분 제한)을 싣는다.
                stop_server(stopped, host, judge::halt_reason(halt, self.lang));
            }
            return Err(halt);
        }
        let addresses = &mut t.addresses;
        let mut connected = |ip: IpAddr| {
            let ip = ip.to_string();
            if !addresses.contains(&ip) {
                addresses.push(ip.clone());
            }
            stopped.observe(host, &ip).is_none()
        };
        let r = call(deadline, &mut connected);
        if let Err(f) = &r {
            if f.stops_server() {
                stop_server(stopped, host, timeout_sentence(self.lang));
            }
        }
        Ok(r)
    }

    fn tls(&self, ep: &Endpoint, host: &str, t: &mut Target, stopped: &mut Stopped) -> Judgement {
        let first = |d: Instant, c: &mut dyn FnMut(IpAddr) -> bool| {
            self.probe.tls(ep, Offer::Common, d, self.cancel, c)
        };
        let r1 = match self.dial(host, t, stopped, &first) {
            Ok(r) => r,
            Err(halt) => return Judgement::unchecked(Why::Halted { halt }),
        };
        t.exchanges.push(Exchange::tls(Offer::Common, &r1));
        let a1 = match (judge::tls_first(&r1), r1) {
            (TlsStep::Done(j), _) => return j,
            (TlsStep::Second, Ok(a)) => a,
            // tls_first 는 Err 에서 늘 Done 이다.
            (TlsStep::Second, Err(f)) => return Judgement::fault(f, Wire::Tls),
        };
        // 중단되면 이 모양으로 보고한다 — 연결 2 를 하지 못한 것과 같다.
        let mut provisional = t.clone();
        apply(&mut provisional, &not_asked(&a1), self.lang);
        self.gate.record(&provisional);
        let second = |d: Instant, c: &mut dyn FnMut(IpAddr) -> bool| {
            self.probe.tls(ep, Offer::PqOnly, d, self.cancel, c)
        };
        match self.dial(host, t, stopped, &second) {
            Ok(r2) => {
                t.exchanges.push(Exchange::tls(Offer::PqOnly, &r2));
                judge::tls_second(&a1, &r2)
            }
            Err(halt) => {
                t.gaps.push(judge::halt_reason(halt, self.lang).to_string());
                not_asked(&a1)
            }
        }
    }

    fn ssh(&self, ep: &Endpoint, host: &str, t: &mut Target, stopped: &mut Stopped) -> Judgement {
        let call =
            |d: Instant, c: &mut dyn FnMut(IpAddr) -> bool| self.probe.ssh(ep, d, self.cancel, c);
        let r = match self.dial(host, t, stopped, &call) {
            Ok(r) => r,
            Err(halt) => return Judgement::unchecked(Why::Halted { halt }),
        };
        t.exchanges.push(Exchange::ssh(&r));
        match &r {
            Ok(SshAnswer::KexInit { kex }) => {
                t.server_kex = kex.iter().take(MAX_SERVER_KEX).cloned().collect();
                t.server_kex_total = kex.len();
            }
            // 더 붙으면 서버의 벌점(PerSourcePenalties)만 는다.
            Ok(SshAnswer::NotAllowed) => stopped.stop(host, not_allowed_sentence(self.lang)),
            _ => {}
        }
        judge::ssh(&r)
    }
}

/// 이 서버에 더 연결하지 않는다. IP 를 그대로 적은 주소면 그 IP 로도 멈춘다 — 연결 단계에서 멈춰 상대 IP 를
/// 적지 못했어도, 그 IP 로 풀리는 다른 이름이 바이트를 보내지 않게 한다. IP 는 `connected` 가 받는 꼴로 적는다.
fn stop_server(stopped: &mut Stopped, host: &str, reason: &str) {
    stopped.stop(host, reason);
    if let Ok(ip) = host.parse::<IpAddr>() {
        stopped.stop_ip(&canonical(ip).to_string(), reason);
    }
}

/// 연결 2 를 하지 못했을 때의 판정 — 연결 1 이 TLS 1.2 면 미적용, 고전 그룹이면 확인 필요다.
fn not_asked(a1: &Answer) -> Judgement {
    judge::tls_second(a1, &Err(Fault::Wire(Failure::Cancelled)))
}

fn wire(ep: &Endpoint) -> Wire {
    match ep.proto {
        Proto::Tls => Wire::Tls,
        Proto::Ssh => Wire::Ssh,
    }
}

pub(super) fn timeout_sentence(lang: Lang) -> &'static str {
    lang.t(
        "같은 서버가 앞선 점검에서 제한 시간 안에 답하지 않아 연결하지 않았습니다.",
        "Not connected: the same server did not answer within the time limit earlier in this run.",
    )
}

pub(super) fn not_allowed_sentence(lang: Lang) -> &'static str {
    lang.t(
        "같은 서버가 앞선 점검에서 지금은 연결을 받지 않는다고 답해 연결하지 않았습니다.",
        "Not connected: the same server answered earlier in this run that it does not accept connections now.",
    )
}

/// 판정을 대상에 옮긴다.
pub(crate) fn apply(t: &mut Target, j: &Judgement, lang: Lang) {
    t.verdict = j.verdict;
    t.reason = j.reason(lang);
    t.support = j.support(lang);
    t.action = j.action(lang).to_string();
    t.chosen = j.chosen.clone();
    t.pq_supported = j.pq_supported;
    t.pq_names = j.pq_names.clone();
    t.answered = j.answered;
}

/// 아직 아무것도 보지 못한 대상.
pub(crate) fn blank(ep: &Endpoint, lang: Lang) -> Target {
    Target {
        id: id_for(&ep.key()),
        address: ep.address(),
        protocol: match ep.proto {
            Proto::Tls => Protocol::Tls,
            Proto::Ssh => Protocol::Ssh,
        },
        verdict: Verdict::ReviewRequired,
        reason: String::new(),
        support: None,
        action: judge::unanswered_action(false, lang).to_string(),
        chosen: None,
        pq_supported: None,
        pq_names: Vec::new(),
        exchanges: Vec::new(),
        server_kex: Vec::new(),
        server_kex_total: 0,
        addresses: Vec::new(),
        answered: false,
        gaps: Vec::new(),
    }
}

/// 입력을 풀고 중복(`Endpoint::key`)을 뺀다 — 차례는 그대로, 50개까지. 풀리지 않는 입력은 부르는 쪽이 이미
/// 거절했다(라이브러리로 부른 경우에만 여기서 빠진다).
pub(crate) fn unique(raw: &[String]) -> Vec<Endpoint> {
    let mut seen = HashSet::new();
    raw.iter()
        .filter_map(|r| Endpoint::parse(r).ok())
        .filter(|e| seen.insert(e.key()))
        .take(MAX_TARGETS)
        .collect()
}

/// `kex:` + SHA-256(열쇠) — 결과 파일의 대상 번호.
pub(crate) fn id_for(key: &str) -> String {
    let digest = Sha256::digest(key.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("kex:{hex}")
}
