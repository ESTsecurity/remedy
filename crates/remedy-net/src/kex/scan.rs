//! 대상을 받은 차례대로 하나씩 — 중복은 [`super::input::Plan`] 이 이미 뺐다. TLS 는 연결 1(보통 클라이언트 꼴)에서
//! 고전 그룹을 고르면 연결 2(X25519MLKEM768 만)를 한 번 더 하고, SSH 는 연결 한 번이다.
//!
//! 시간 안에 답하지 않은 서버와 지금은 연결을 받지 않는다고 답한 SSH 서버에는 **더 연결하지 않는다** —
//! 규약 · 포트가 달라도, 이름이 달라도 연결한 IP 가 같으면 같은 서버다(url 과 같은 [`Stopped`]). 끊김 · RST ·
//! 경보는 TLS 의 정상적인 거절일 수 있어 멈추지 않는다.
//!
//! **대역에서 펼친 주소**(코어 1.34.0): 연결 맺기에 3초를 두고, 첫 연결이 연결 맺기 단계에서 끝나면 *서비스 없음*
//! 이다(닫힘 · 응답 없음 — 합친 판정에 넣지 않는다). 닿지 않은 IP(시간 초과 · 주소 없음)의 다른 대역 대상은 연결하지
//! 않고 서비스 없음으로 센다 — RST 는 호스트가 살아 있다는 뜻이라 건너뛰지 않는다. 대역 대상이 멈춘 서버는 대역
//! 대상만 건너뛴다 — 같은 IP 를 직접 적은 대상은 연결한다. 적은 주소 · 목록 주소는 2차 그대로다.

use super::hello::{Answer, Offer};
use super::input::{Endpoint, Proto, Source};
use super::judge::{self, Absent, Gone, Judgement, TlsStep, Why, Wire};
use super::pace::{Gate, MAX_TARGETS};
use super::probe::{Due, Fault, Probe};
use super::report::{Exchange, Origin, Protocol, Target, Verdict, MAX_SERVER_KEX};
use super::ssh::SshAnswer;
use crate::url::input::canonical;
use crate::url::policy::{Cancel, Halt};
use crate::url::stop::Stopped;
use crate::url::wire::Failure;
use remedy_sdk::i18n::Lang;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub(crate) struct Scan<'a> {
    pub(crate) probe: &'a dyn Probe,
    pub(crate) gate: &'a dyn Gate,
    pub(crate) cancel: &'a Cancel,
    /// 연결 하나의 시한 — 관문 앞에서 정한다(간격 기다림 · 이름 풀이를 포함한다).
    pub(crate) timeout: Duration,
    /// 대역에서 펼친 주소의 연결 맺기 시한 — 관문을 지난 뒤부터 센다(`timeout` 안에서).
    pub(crate) range_connect: Duration,
    pub(crate) lang: Lang,
}

/// 연결 하나의 결과 — 관문에서 멈췄으면 `Err(halt)`.
type Dialed<T> = Result<Dial<T>, Halt>;

/// 관문을 지난 연결 하나.
struct Dial<T> {
    result: Result<T, Fault>,
    /// TCP 연결을 맺었는가(연결 단계 표지 — `connected` 가 불렸다).
    reached: bool,
}

/// 시한과 '연결했다' 알림을 받아 연결 한 번을 하는 것.
type Call<'a, T> = dyn Fn(Due, &mut dyn FnMut(IpAddr) -> bool) -> Result<T, Fault> + 'a;

/// 이 실행에서 더 연결하지 않을 서버.
#[derive(Default)]
struct Memory {
    /// 적은 주소 · 목록 주소가 멈춘 서버 — 모든 대상이 따른다(2차 그대로).
    stopped: Stopped,
    /// 대역 주소가 멈춘 서버 — 대역 대상만 따른다.
    range_stopped: Stopped,
    /// 첫 연결이 연결 맺기 단계에서 닿지 않은 IP — 대역 대상만 건너뛴다(서비스 없음).
    gone: HashMap<String, Gone>,
}

impl Memory {
    fn reason(&self, host: &str, range: bool) -> Option<String> {
        self.stopped
            .reason(host)
            .or_else(|| range.then(|| self.range_stopped.reason(host)).flatten())
    }

    /// 이 서버에 더 연결하지 않는다. IP 를 그대로 적은 주소면 그 IP 로도 멈춘다 — 연결 단계에서 멈춰 상대 IP 를
    /// 적지 못했어도, 그 IP 로 풀리는 다른 이름이 바이트를 보내지 않게 한다. IP 는 `connected` 가 받는 꼴로 적는다.
    fn stop(&mut self, host: &str, range: bool, reason: &str) {
        let s = if range {
            &mut self.range_stopped
        } else {
            &mut self.stopped
        };
        s.stop(host, reason);
        if let Ok(ip) = host.parse::<IpAddr>() {
            s.stop_ip(&canonical(ip).to_string(), reason);
        }
    }

    /// 연결한 상대 IP 를 적는다 — 보내도 되면 참.
    fn observe(&mut self, host: &str, ip: &str, range: bool) -> bool {
        let all = self.stopped.observe(host, ip).is_none();
        if !range {
            return all;
        }
        self.range_stopped.observe(host, ip).is_none() && all
    }
}

impl Scan<'_> {
    /// 받은 차례로 하나씩 — 끝낸 대상마다 `done`. 대상 수의 상한은 부르는 쪽([`within_cap`])이 지킨다.
    pub(crate) fn run(&self, targets: &[Endpoint], done: &mut dyn FnMut(&Target)) -> Vec<Target> {
        let mut memory = Memory::default();
        let mut out = Vec::with_capacity(targets.len());
        for ep in targets {
            let t = self.one(ep, &mut memory);
            done(&t);
            out.push(t);
        }
        out
    }

    fn one(&self, ep: &Endpoint, m: &mut Memory) -> Target {
        let mut t = blank(ep, self.lang);
        let host = ep.server_host();
        let range = ep.source.is_range();
        let gone = if range {
            m.gone.get(&host).copied()
        } else {
            None
        };
        let j = if let Some(gone) = gone {
            Judgement::absent(Absent::Skipped(gone))
        } else if let Some(sentence) = m.reason(&host, range) {
            Judgement::unchecked(Why::Skipped { sentence })
        } else if self.cancel.is_set() {
            Judgement::fault(Fault::Wire(Failure::Cancelled), wire(ep))
        } else {
            match ep.proto {
                Proto::Tls => self.tls(ep, &host, &mut t, m),
                Proto::Ssh => self.ssh(ep, &host, &mut t, m),
            }
        };
        apply(&mut t, &j, self.lang);
        self.gate.record(&t);
        t
    }

    /// 관문을 지나 연결 한 번 — 상대 IP 를 적고, 이미 멈춘 서버의 IP 면 아무것도 보내지 않게 한다.
    fn dial<T>(
        &self,
        ep: &Endpoint,
        host: &str,
        t: &mut Target,
        m: &mut Memory,
        call: &Call<'_, T>,
    ) -> Dialed<T> {
        let deadline = Instant::now() + self.timeout;
        let range = ep.source.is_range();
        if let Err(halt) = self.gate.before_connect(deadline, self.cancel) {
            if halt.stops_server() {
                // 서버가 아니라 관문이 멈췄다 — 같은 서버의 뒤 주소에도 그 까닭(예: 실행 35분 제한)을 싣는다.
                m.stop(host, range, judge::halt_reason(halt, self.lang));
            }
            return Err(halt);
        }
        let due = if range {
            Due {
                by: deadline,
                connect: (Instant::now() + self.range_connect).min(deadline),
            }
        } else {
            Due::whole(deadline)
        };
        let mut reached = false;
        let result = {
            let addresses = &mut t.addresses;
            let mut connected = |ip: IpAddr| {
                reached = true;
                let ip = ip.to_string();
                if !addresses.contains(&ip) {
                    addresses.push(ip.clone());
                }
                m.observe(host, &ip, range)
            };
            call(due, &mut connected)
        };
        if let Err(f) = &result {
            if f.stops_server() {
                m.stop(host, range, timeout_sentence(self.lang));
            }
        }
        Ok(Dial { result, reached })
    }

    /// 첫 연결이 연결 맺기 단계에서 끝났는가 — 대역 주소면 서비스 없음. IP 를 그대로 적은 주소가 닿지 않았으면
    /// (시간 초과 · 주소 없음) 그 IP 를 적어 두고 같은 IP 의 대역 대상을 건너뛴다.
    fn absent<T>(
        &self,
        ep: &Endpoint,
        host: &str,
        d: &Dial<T>,
        m: &mut Memory,
    ) -> Option<Judgement> {
        let Err(Fault::Wire(f)) = &d.result else {
            return None;
        };
        if d.reached {
            return None;
        }
        let absent = match f {
            Failure::Timeout => Absent::Silent,
            Failure::Refused | Failure::Closed => Absent::Refused,
            Failure::Other | Failure::Dns => Absent::Unreachable,
            _ => return None,
        };
        if let (Some(_), Some(gone)) = (ep.ip, absent.gone()) {
            m.gone.insert(host.to_string(), gone);
        }
        ep.source.is_range().then(|| Judgement::absent(absent))
    }

    fn tls(&self, ep: &Endpoint, host: &str, t: &mut Target, m: &mut Memory) -> Judgement {
        let first = |d: Due, c: &mut dyn FnMut(IpAddr) -> bool| {
            self.probe.tls(ep, Offer::Common, d, self.cancel, c)
        };
        let d1 = match self.dial(ep, host, t, m, &first) {
            Ok(d) => d,
            Err(halt) => return Judgement::unchecked(Why::Halted { halt }),
        };
        t.exchanges.push(Exchange::tls(Offer::Common, &d1.result));
        if let Some(j) = self.absent(ep, host, &d1, m) {
            return j;
        }
        let r1 = d1.result;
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
        let second = |d: Due, c: &mut dyn FnMut(IpAddr) -> bool| {
            self.probe.tls(ep, Offer::PqOnly, d, self.cancel, c)
        };
        match self.dial(ep, host, t, m, &second) {
            Ok(d2) => {
                t.exchanges.push(Exchange::tls(Offer::PqOnly, &d2.result));
                judge::tls_second(&a1, &d2.result)
            }
            Err(halt) => {
                t.gaps.push(judge::halt_reason(halt, self.lang).to_string());
                not_asked(&a1)
            }
        }
    }

    fn ssh(&self, ep: &Endpoint, host: &str, t: &mut Target, m: &mut Memory) -> Judgement {
        let call =
            |d: Due, c: &mut dyn FnMut(IpAddr) -> bool| self.probe.ssh(ep, d, self.cancel, c);
        let d = match self.dial(ep, host, t, m, &call) {
            Ok(d) => d,
            Err(halt) => return Judgement::unchecked(Why::Halted { halt }),
        };
        t.exchanges.push(Exchange::ssh(&d.result));
        if let Some(j) = self.absent(ep, host, &d, m) {
            return j;
        }
        match &d.result {
            Ok(SshAnswer::KexInit { kex }) => {
                t.server_kex = kex.iter().take(MAX_SERVER_KEX).cloned().collect();
                t.server_kex_total = kex.len();
            }
            // 더 붙으면 서버의 벌점(PerSourcePenalties)만 는다.
            Ok(SshAnswer::NotAllowed) => {
                let s = not_allowed_sentence(self.lang);
                if ep.source.is_range() {
                    m.range_stopped.stop(host, s);
                } else {
                    m.stopped.stop(host, s);
                }
            }
            _ => {}
        }
        judge::ssh(&d.result)
    }
}

/// 대상 수가 상한 안인가 — 상한은 검사하는 자리(인자 · 묻기)가 지킨다. 여기를 넘는 목록은 말없이 자르지 않고
/// 처리 실패(7)로 끝낸다(2차의 `.take` 는 넘는 것을 말없이 잘랐다).
pub(crate) fn within_cap(targets: &[Endpoint]) -> bool {
    targets.len() <= MAX_TARGETS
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
    t.no_service = j.no_service();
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
    let (origin, range) = match ep.source {
        Source::Typed => (Origin::Typed, None),
        Source::List => (Origin::List, None),
        Source::Range(cidr) => (Origin::Range, Some(cidr.to_string())),
    };
    Target {
        id: id_for(&ep.key()),
        address: ep.address(),
        protocol: match ep.proto {
            Proto::Tls => Protocol::Tls,
            Proto::Ssh => Protocol::Ssh,
        },
        origin,
        range,
        no_service: None,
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

/// `kex:` + SHA-256(`tls:host:port` · `ssh:host:port`) — 결과 파일의 대상 번호.
pub(crate) fn id_for(key: &str) -> String {
    let digest = Sha256::digest(key.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("kex:{hex}")
}
