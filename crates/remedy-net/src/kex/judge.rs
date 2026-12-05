//! 판정 표 — 받은 답을 적용 · 미적용 · 확인 필요로 옮기고, 화면에 낼 까닭 · 지원 줄 · 할 일을 고른다. 통신은 없다.
//!
//! TLS 는 연결 1(보통 클라이언트 꼴)에서 서버가 X25519MLKEM768 을 고르면 적용이다. 고전 그룹을 고르면 연결 2
//! (X25519MLKEM768 만)로 지원 여부만 더 잰다 — 판정은 미적용 그대로고, 연결 2 는 '지원' 줄을 정한다. SSH 는
//! 기준 클라이언트(OpenSSH 10.x 기본)가 서버와 맺을 키 교환으로 센다. 화면 문장은 '취약' 을 쓰지 않는다.

use super::hello::{alert_name, Answer, Offer};
use super::names::{group_name, SSH_PQ, X25519MLKEM768};
use super::probe::Fault;
use super::report::{Exchange, Verdict};
use super::ssh::{choose, SshAnswer};
use crate::url::policy::Halt;
use crate::url::wire::Failure;
use remedy_sdk::i18n::Lang;

/// 어느 규약의 문장인가 — 같은 고장도 TLS · SSH 가 다르게 말한다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wire {
    Tls,
    Ssh,
}

/// 판정의 까닭.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Why {
    Hybrid,
    ClassicSupported {
        group: u16,
    },
    ClassicRefused {
        group: u16,
        alert: u8,
    },
    Tls12,
    FirstAlert {
        alert: u8,
    },
    OddRetry,
    Downgrade,
    SecondUnclear {
        group: u16,
        second: Result<Answer, Fault>,
    },
    SshPq {
        name: &'static str,
    },
    SshClassic {
        name: Option<&'static str>,
    },
    NotAllowed,
    Disconnect,
    NotSsh2,
    Fault {
        fault: Fault,
        wire: Wire,
    },
    /// 관문(간격 · 상한 · 시한 · 취소)에서 멈춰 연결하지 않았다.
    Halted {
        halt: Halt,
    },
    /// 같은 서버를 앞서 멈췄다 — 문장은 멈출 때 정했다(실행 언어).
    Skipped {
        sentence: String,
    },
}

/// 주소 하나의 판정.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Judgement {
    pub(crate) verdict: Verdict,
    pub(crate) why: Why,
    /// 서버가 기본으로 고른 것 — TLS 그룹 이름 · SSH 키 교환 이름.
    pub(crate) chosen: Option<String>,
    /// 근거가 없으면 `None`.
    pub(crate) pq_supported: Option<bool>,
    /// 서버가 받은 PQC 이름.
    pub(crate) pq_names: Vec<String>,
    /// 서버가 판정에 쓴 답을 보냈는가.
    pub(crate) answered: bool,
}

impl Judgement {
    fn new(verdict: Verdict, why: Why, answered: bool) -> Judgement {
        Judgement {
            verdict,
            why,
            chosen: None,
            pq_supported: None,
            pq_names: Vec::new(),
            answered,
        }
    }

    fn review(why: Why, answered: bool) -> Judgement {
        Judgement::new(Verdict::ReviewRequired, why, answered)
    }

    /// 연결하지 않은 주소 — 관문에서 멈췄거나 같은 서버를 앞서 멈췄다.
    pub(crate) fn unchecked(why: Why) -> Judgement {
        Judgement::review(why, false)
    }

    pub(crate) fn fault(fault: Fault, wire: Wire) -> Judgement {
        Judgement::review(Why::Fault { fault, wire }, fault.answered())
    }

    fn supported(mut self, names: Vec<String>) -> Judgement {
        self.pq_supported = Some(!names.is_empty());
        self.pq_names = names;
        self
    }

    fn chose(mut self, name: Option<String>) -> Judgement {
        self.chosen = name;
        self
    }

    pub(crate) fn reason(&self, lang: Lang) -> String {
        self.why.reason(lang)
    }

    /// 지원 줄 — 미적용인데 PQC 를 받는 서버일 때만.
    pub(crate) fn support(&self, lang: Lang) -> Option<String> {
        if self.verdict != Verdict::NotApplied || self.pq_supported != Some(true) {
            return None;
        }
        Some(match self.why {
            Why::SshClassic { .. } => {
                let names = self.pq_names.join(", ");
                lang.pick(
                    format!("PQC 키 교환({names})을 지원합니다 — KexAlgorithms 의 맨 앞에 mlkem768x25519-sha256 을 두면 적용됩니다."),
                    format!("PQC key exchange ({names}) is supported — putting mlkem768x25519-sha256 first in KexAlgorithms applies it."),
                )
            }
            _ => lang
                .t(
                    "PQC 를 지원합니다 — 그룹 순서에서 X25519MLKEM768 을 앞에 두면 적용됩니다.",
                    "PQC is supported — putting X25519MLKEM768 first in the group order applies it.",
                )
                .to_string(),
        })
    }

    pub(crate) fn action(&self, lang: Lang) -> &'static str {
        match (&self.why, self.verdict) {
            (_, Verdict::Applied) => lang.t("따로 할 일은 없습니다.", "Nothing to do."),
            (Why::ClassicSupported { .. }, _) => lang.t(
                "서버(또는 앞단 TLS 종단)의 그룹 순서에서 X25519MLKEM768 을 맨 앞에 두십시오.",
                "Put X25519MLKEM768 first in the group order of the server (or the TLS endpoint in front of it).",
            ),
            (Why::ClassicRefused { .. }, _) => lang.t(
                "서버(또는 앞단 TLS 종단)를 X25519MLKEM768 을 지원하는 버전(예: OpenSSL 3.5 이상)으로 올리고 그룹 순서의 맨 앞에 두십시오.",
                "Update the server (or the TLS endpoint in front of it) to a version that supports X25519MLKEM768 and put it first in the group order (for example OpenSSL 3.5 or later).",
            ),
            (Why::Tls12, _) => lang.t(
                "TLS 1.3 을 켜고 그룹 순서의 맨 앞에 X25519MLKEM768 을 두십시오.",
                "Turn on TLS 1.3 and put X25519MLKEM768 first in the group order.",
            ),
            (Why::SshClassic { .. }, _) => ssh_action(self.pq_supported == Some(true), lang),
            (Why::NotAllowed, _) => lang.t("잠시 뒤 다시 점검하십시오.", "Check again a little later."),
            _ => unanswered_action(self.answered, lang),
        }
    }
}

fn ssh_action(supported: bool, lang: Lang) -> &'static str {
    if supported {
        lang.t(
            "sshd 설정 KexAlgorithms 의 맨 앞에 mlkem768x25519-sha256 을 두십시오.",
            "Put mlkem768x25519-sha256 first in KexAlgorithms in the sshd configuration.",
        )
    } else {
        lang.t(
            "OpenSSH 9.9 이상으로 올리고 KexAlgorithms 의 맨 앞에 mlkem768x25519-sha256 을 두십시오 — 10.0 부터는 기본으로 그렇게 합니다.",
            "Update to OpenSSH 9.9 or later and put mlkem768x25519-sha256 first in KexAlgorithms — 10.0 and later do so by default.",
        )
    }
}

/// 확인 필요의 할 일 — 서버가 답했으면 설정을, 답하지 않았으면 연결을 본다.
pub(crate) fn unanswered_action(answered: bool, lang: Lang) -> &'static str {
    if answered {
        lang.t(
            "서버 또는 앞단 장비의 TLS · SSH 설정을 확인한 뒤 다시 점검하십시오.",
            "Check the TLS or SSH settings of the server or the device in front of it, then check again.",
        )
    } else {
        lang.t(
            "주소와 포트가 맞는지, 이 PC 에서 그 서버에 연결할 수 있는지 확인한 뒤 다시 점검하십시오.",
            "Check the address and port and that this PC can reach the server, then check again.",
        )
    }
}

/// 연결 1 다음.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TlsStep {
    Done(Judgement),
    /// 고전 그룹 · TLS 1.2 — 연결 2 로 지원 여부를 더 잰다.
    Second,
}

/// 연결 1(보통 클라이언트 꼴)의 답.
pub(crate) fn tls_first(r1: &Result<Answer, Fault>) -> TlsStep {
    let done = |j| TlsStep::Done(j);
    match *r1 {
        Ok(Answer::Hello13 {
            group: X25519MLKEM768,
        }) => done(
            Judgement::new(Verdict::Applied, Why::Hybrid, true)
                .chose(Some(group_name(X25519MLKEM768)))
                .supported(vec![group_name(X25519MLKEM768)]),
        ),
        Ok(Answer::Hello13 { .. })
        | Ok(Answer::Retry {
            group: Some(0x0017 | 0x0018),
        })
        | Ok(Answer::Hello12 { .. }) => TlsStep::Second,
        Ok(Answer::Retry { .. }) => done(Judgement::review(Why::OddRetry, true)),
        Ok(Answer::Downgrade) => done(Judgement::review(Why::Downgrade, true)),
        Ok(Answer::Alert { description, .. }) => done(Judgement::review(
            Why::FirstAlert { alert: description },
            true,
        )),
        Err(f) => done(Judgement::fault(f, Wire::Tls)),
    }
}

/// 연결 2(X25519MLKEM768 만)의 답 — `r1` 은 연결 1 이 받은 고전 답(Hello13 · 정상 HRR · Hello12)이다.
pub(crate) fn tls_second(r1: &Answer, r2: &Result<Answer, Fault>) -> Judgement {
    let pq_hello = matches!(
        r2,
        Ok(Answer::Hello13 {
            group: X25519MLKEM768
        })
    );
    let refused = |codes: &[u8]| matches!(r2, Ok(Answer::Alert { description, .. }) if codes.contains(description));
    let group = match *r1 {
        Answer::Hello13 { group } | Answer::Retry { group: Some(group) } => group,
        _ => {
            // TLS 1.2 로 답한 서버 — 판정은 연결 1 로 미적용이고, 연결 2 는 지원 줄만 정한다(2026-12-05 카드).
            let j = Judgement::new(Verdict::NotApplied, Why::Tls12, true);
            return match (pq_hello, refused(&[40, 71, 70])) {
                (true, _) => j.supported(vec![group_name(X25519MLKEM768)]),
                (false, true) => j.supported(Vec::new()),
                (false, false) => j,
            };
        }
    };
    let chosen = Some(group_name(group));
    if pq_hello {
        return Judgement::new(Verdict::NotApplied, Why::ClassicSupported { group }, true)
            .chose(chosen)
            .supported(vec![group_name(X25519MLKEM768)]);
    }
    if let Ok(Answer::Alert { description, .. }) = *r2 {
        if refused(&[40, 71]) {
            let why = Why::ClassicRefused {
                group,
                alert: description,
            };
            return Judgement::new(Verdict::NotApplied, why, true)
                .chose(chosen)
                .supported(Vec::new());
        }
    }
    let answered = match r2 {
        Ok(_) => true,
        Err(f) => f.answered(),
    };
    Judgement::review(Why::SecondUnclear { group, second: *r2 }, answered).chose(chosen)
}

/// SSH — 서버의 KEXINIT 하나.
pub(crate) fn ssh(r: &Result<SshAnswer, Fault>) -> Judgement {
    let kex = match r {
        Ok(SshAnswer::KexInit { kex }) => kex,
        Ok(SshAnswer::NotAllowed) => return Judgement::review(Why::NotAllowed, true),
        Ok(SshAnswer::Disconnect) => return Judgement::review(Why::Disconnect, true),
        Ok(SshAnswer::NotSsh2) => return Judgement::review(Why::NotSsh2, true),
        Err(f) => return Judgement::fault(*f, Wire::Ssh),
    };
    let choice = choose(kex);
    let chosen = choice.chosen.map(str::to_string);
    match choice.chosen {
        Some(name) if SSH_PQ.contains(&name) => {
            Judgement::new(Verdict::Applied, Why::SshPq { name }, true)
                .chose(chosen)
                .supported(choice.pq)
        }
        name => Judgement::new(Verdict::NotApplied, Why::SshClassic { name }, true)
            .chose(chosen)
            .supported(choice.pq),
    }
}

impl Why {
    pub(crate) fn reason(&self, lang: Lang) -> String {
        match self {
            Why::SecondUnclear { group, second } => {
                let g = group_name(*group);
                let s = Exchange::tls(Offer::PqOnly, second).short(lang);
                lang.pick(
                    format!("서버가 {g} 를 골랐지만, X25519MLKEM768 만 제시한 연결의 답({s})으로는 지원 여부를 가릴 수 없습니다."),
                    format!("The server chose {g}, but the answer to the X25519MLKEM768-only offer ({s}) does not tell whether it is supported."),
                )
            }
            Why::Fault { fault, wire } => fault_reason(*fault, *wire, lang).to_string(),
            Why::Halted { halt } => halt_reason(*halt, lang).to_string(),
            Why::Skipped { sentence } => sentence.clone(),
            Why::SshPq { .. }
            | Why::SshClassic { .. }
            | Why::NotAllowed
            | Why::Disconnect
            | Why::NotSsh2 => self.ssh_reason(lang),
            _ => self.tls_reason(lang),
        }
    }

    fn tls_reason(&self, lang: Lang) -> String {
        match self {
            Why::Hybrid => lang
                .t(
                    "서버가 키 교환에 X25519MLKEM768 을 골랐습니다.",
                    "The server chose X25519MLKEM768 for the key exchange.",
                )
                .to_string(),
            Why::ClassicSupported { group } => {
                let g = group_name(*group);
                lang.pick(
                    format!("서버가 보통의 클라이언트에게 X25519MLKEM768 대신 {g} 를 골랐습니다."),
                    format!("For a typical client the server chose {g} instead of X25519MLKEM768."),
                )
            }
            Why::ClassicRefused { group, alert } => {
                let g = group_name(*group);
                lang.pick(
                    format!("서버가 {g} 를 골랐고, X25519MLKEM768 만 제시한 연결은 경보 {alert} 로 거절했습니다."),
                    format!("The server chose {g} and refused a connection offering only X25519MLKEM768 (alert {alert})."),
                )
            }
            Why::FirstAlert { alert } => {
                let name = alert_name(*alert);
                lang.pick(
                    format!("서버가 보통의 클라이언트 꼴 제시에 경보 {alert}({name})로 답해 키 교환을 가릴 수 없습니다."),
                    format!("The server answered a typical client's offer with alert {alert} ({name}), so the key exchange cannot be told."),
                )
            }
            _ => self.fixed_tls_reason(lang).to_string(),
        }
    }

    fn fixed_tls_reason(&self, lang: Lang) -> &'static str {
        match self {
            Why::Tls12 => lang.t(
                "서버가 TLS 1.3 대신 TLS 1.2 로 답했습니다 — X25519MLKEM768 은 TLS 1.3 에서만 씁니다.",
                "The server answered with TLS 1.2 instead of TLS 1.3 — X25519MLKEM768 is used only with TLS 1.3.",
            ),
            Why::OddRetry => lang.t(
                "서버가 TLS 규약과 맞지 않게 다시 요청(HRR)해 키 교환을 가릴 수 없습니다.",
                "The server asked again (HRR) in a way TLS does not allow, so the key exchange cannot be told.",
            ),
            _ => lang.t(
                "서버가 TLS 1.2 로 답하며 가는 길에서 TLS 1.3 제시가 지워졌다는 표시를 보냈습니다.",
                "The server answered with TLS 1.2 and signalled that the TLS 1.3 offer was removed on the way.",
            ),
        }
    }

    fn ssh_reason(&self, lang: Lang) -> String {
        match self {
            Why::SshPq { name } => lang.pick(
                format!("기준 클라이언트(OpenSSH 10.x 기본)와 이 서버는 {name} 으로 키를 교환합니다."),
                format!("With the reference client (OpenSSH 10.x defaults) this server exchanges keys with {name}."),
            ),
            Why::SshClassic { name: Some(name) } => lang.pick(
                format!("기준 클라이언트(OpenSSH 10.x 기본)와 이 서버는 PQC 가 아닌 {name} 으로 키를 교환합니다."),
                format!("With the reference client (OpenSSH 10.x defaults) this server exchanges keys with {name}, which is not PQC."),
            ),
            Why::SshClassic { name: None } => lang
                .t(
                    "기준 클라이언트(OpenSSH 10.x 기본)와 이 서버가 함께 쓰는 키 교환이 없습니다.",
                    "The reference client (OpenSSH 10.x defaults) and this server share no key exchange.",
                )
                .to_string(),
            Why::NotAllowed => lang
                .t(
                    "서버가 지금은 연결을 받지 않는다는 답(Not allowed at this time)을 보냈습니다.",
                    "The server answered that it does not accept connections now (Not allowed at this time).",
                )
                .to_string(),
            Why::Disconnect => lang
                .t(
                    "서버가 키 교환 목록을 보내기 전에 연결 끊기(SSH_MSG_DISCONNECT)를 보냈습니다.",
                    "The server sent a disconnect (SSH_MSG_DISCONNECT) before its key exchange list.",
                )
                .to_string(),
            _ => lang
                .t("SSH 2 서버가 아닙니다.", "This is not an SSH 2 server.")
                .to_string(),
        }
    }
}

/// 관문에서 멈춘 까닭.
pub(crate) fn halt_reason(halt: Halt, lang: Lang) -> &'static str {
    match halt {
        Halt::Limit => lang.t(
            "실행 전체 연결 100회에 닿아 연결하지 않았습니다.",
            "Not connected: the run reached its limit of 100 connections.",
        ),
        Halt::UrlDeadline => lang.t(
            "연결 하나의 10초 제한이 간격을 기다리는 동안 지났습니다.",
            "The 10-second limit for one connection passed while waiting for the interval.",
        ),
        Halt::RunDeadline => lang.t(
            "실행 전체 10분 제한을 넘었습니다.",
            "The 10-minute limit for the run passed.",
        ),
        Halt::Cancelled => lang.t("점검을 취소했습니다.", "The check was cancelled."),
    }
}

/// 고장의 까닭 — 연결 단계의 것은 TLS · SSH 가 같다.
pub(crate) fn fault_reason(fault: Fault, wire: Wire, lang: Lang) -> &'static str {
    match fault {
        Fault::Wire(f) => wire_reason(f, lang),
        Fault::Truncated => match wire {
            Wire::Tls => lang.t(
                "서버가 첫 응답을 다 보내기 전에 연결을 끊었습니다.",
                "The server closed the connection before finishing its first answer.",
            ),
            Wire::Ssh => lang.t(
                "식별 줄과 키 교환 목록을 다 받기 전에 서버가 연결을 끊었습니다 — SSH 서버가 아닐 수 있습니다.",
                "The server closed the connection before sending its identification and key exchange list — it may not be an SSH server.",
            ),
        },
        Fault::NotTls { ssh: true } => lang.t(
            "TLS 가 아니라 SSH 서버가 답했습니다 — ssh:// 로 적어 다시 점검하십시오.",
            "An SSH server answered, not TLS — write the address with ssh:// and check again.",
        ),
        Fault::NotTls { ssh: false } => lang.t(
            "TLS 서버의 답이 아닙니다.",
            "The answer is not from a TLS server.",
        ),
        Fault::Malformed => match wire {
            Wire::Tls => lang.t(
                "서버의 첫 응답이 TLS 규약과 맞지 않습니다.",
                "The server's first answer does not follow TLS.",
            ),
            Wire::Ssh => lang.t(
                "서버의 첫 패킷이 SSH 규약과 맞지 않습니다.",
                "The server's first packet does not follow SSH.",
            ),
        },
        Fault::TooLarge => lang.t(
            "서버의 첫 응답이 상한(TLS 32 KiB · SSH 64 KiB)을 넘었습니다.",
            "The server's first answer exceeded the limit (TLS 32 KiB · SSH 64 KiB).",
        ),
        Fault::Local => lang.t(
            "이 PC 에서 난수를 얻지 못해 탐침을 짓지 못했습니다.",
            "Could not build the probe: no random numbers on this PC.",
        ),
    }
}

fn wire_reason(f: Failure, lang: Lang) -> &'static str {
    match f {
        Failure::Stopped => lang.t(
            "앞서 답하지 않은 서버와 IP 가 같아 아무것도 보내지 않고 연결을 닫았습니다.",
            "Closed the connection without sending anything: the IP belongs to a server that stopped answering earlier.",
        ),
        Failure::Cancelled => lang.t(
            "점검을 취소해 연결하지 않았습니다.",
            "The check was cancelled, so no connection was made.",
        ),
        Failure::Timeout => lang.t(
            "제한 시간(10초) 안에 서버의 답을 받지 못했습니다.",
            "No answer from the server within the 10-second limit.",
        ),
        Failure::Dns => lang.t(
            "DNS 에서 호스트 이름의 주소를 찾지 못했습니다.",
            "Could not resolve the host name (DNS).",
        ),
        Failure::Refused => lang.t(
            "서버가 연결을 거부했습니다 — 포트가 닫혀 있거나 막혀 있습니다.",
            "The server refused the connection — the port is closed or blocked.",
        ),
        Failure::Closed => lang.t(
            "서버가 답하기 전에 연결을 끊었습니다.",
            "The server closed the connection before answering.",
        ),
        _ => lang.t(
            "서버와 연결하지 못했습니다.",
            "Could not connect to the server.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kex::names::{SECP256R1, X25519};

    fn first(r1: Result<Answer, Fault>) -> Judgement {
        match tls_first(&r1) {
            TlsStep::Done(j) => j,
            TlsStep::Second => panic!("연결 1 에서 끝나야 한다: {r1:?}"),
        }
    }

    fn row(j: &Judgement) -> (Verdict, Option<bool>, Option<&str>, bool) {
        (j.verdict, j.pq_supported, j.chosen.as_deref(), j.answered)
    }

    const A: Verdict = Verdict::Applied;
    const N: Verdict = Verdict::NotApplied;
    const R: Verdict = Verdict::ReviewRequired;

    #[test]
    fn every_tls_row_of_the_table() {
        // 연결 1 에서 끝나는 갈래.
        let hybrid = first(Ok(Answer::Hello13 {
            group: X25519MLKEM768,
        }));
        assert_eq!(row(&hybrid), (A, Some(true), Some("X25519MLKEM768"), true));
        for r1 in [
            Ok(Answer::Retry {
                group: Some(X25519MLKEM768),
            }),
            Ok(Answer::Retry {
                group: Some(X25519),
            }),
            Ok(Answer::Retry {
                group: Some(0x1234),
            }),
            Ok(Answer::Retry { group: None }),
        ] {
            assert_eq!(first(r1).why, Why::OddRetry, "{r1:?}");
        }
        assert_eq!(first(Ok(Answer::Downgrade)).why, Why::Downgrade);
        let alert = first(Ok(Answer::Alert {
            level: 2,
            description: 40,
        }));
        assert_eq!((alert.verdict, alert.answered), (R, true));
        let timeout = first(Err(Fault::Wire(Failure::Timeout)));
        assert_eq!(row(&timeout), (R, None, None, false));
        assert!(first(Err(Fault::Malformed)).answered);
        // 연결 2 로 가는 갈래.
        for r1 in [
            Ok(Answer::Hello13 { group: X25519 }),
            Ok(Answer::Retry {
                group: Some(SECP256R1),
            }),
            Ok(Answer::Retry {
                group: Some(0x0018),
            }),
            Ok(Answer::Hello12 { version: 0x0303 }),
        ] {
            assert_eq!(tls_first(&r1), TlsStep::Second, "{r1:?}");
        }
        // 연결 1 이 고전 X25519.
        let c = Answer::Hello13 { group: X25519 };
        let pq = Ok(Answer::Hello13 {
            group: X25519MLKEM768,
        });
        let j = tls_second(&c, &pq);
        assert_eq!(row(&j), (N, Some(true), Some("X25519"), true));
        assert!(j.support(Lang::Ko).is_some());
        for d in [40, 71] {
            let j = tls_second(
                &c,
                &Ok(Answer::Alert {
                    level: 2,
                    description: d,
                }),
            );
            assert_eq!(row(&j), (N, Some(false), Some("X25519"), true), "경보 {d}");
            assert_eq!(j.support(Lang::Ko), None);
        }
        let j = tls_second(
            &c,
            &Ok(Answer::Alert {
                level: 2,
                description: 47,
            }),
        );
        assert_eq!(row(&j), (R, None, Some("X25519"), true));
        // 연결 1 이 TLS 1.2 — 무엇을 받아도 미적용이다.
        let t = Answer::Hello12 { version: 0x0303 };
        assert_eq!(row(&tls_second(&t, &pq)), (N, Some(true), None, true));
        let alert70 = Ok(Answer::Alert {
            level: 2,
            description: 70,
        });
        assert_eq!(row(&tls_second(&t, &alert70)), (N, Some(false), None, true));
        let reset = Err(Fault::Wire(Failure::Closed));
        assert_eq!(row(&tls_second(&t, &reset)), (N, None, None, true));
    }

    #[test]
    fn every_ssh_row_of_the_table() {
        let kex = |s: &str| {
            Ok(SshAnswer::KexInit {
                kex: s.split(',').map(str::to_string).collect(),
            })
        };
        let applied = ssh(&kex("mlkem768x25519-sha256,curve25519-sha256,ext-info-s"));
        assert_eq!(
            row(&applied),
            (A, Some(true), Some("mlkem768x25519-sha256"), true)
        );
        let supported = ssh(&kex("curve25519-sha256,mlkem768nistp256-sha256"));
        assert_eq!(
            row(&supported),
            (N, Some(true), Some("curve25519-sha256"), true)
        );
        assert!(supported
            .support(Lang::Ko)
            .unwrap()
            .contains("mlkem768nistp256-sha256"));
        let nistp_only = ssh(&kex("mlkem1024nistp384-sha384"));
        assert_eq!(row(&nistp_only), (N, Some(true), None, true));
        let classic = ssh(&kex("curve25519-sha256"));
        assert_eq!(
            row(&classic),
            (N, Some(false), Some("curve25519-sha256"), true)
        );
        assert_eq!(classic.support(Lang::Ko), None);
        for (r, why) in [
            (Ok(SshAnswer::NotAllowed), Why::NotAllowed),
            (Ok(SshAnswer::Disconnect), Why::Disconnect),
            (Ok(SshAnswer::NotSsh2), Why::NotSsh2),
        ] {
            let j = ssh(&r);
            assert_eq!((j.verdict, j.why, j.answered), (R, why, true));
        }
        let refused = ssh(&Err(Fault::Wire(Failure::Refused)));
        assert_eq!(row(&refused), (R, None, None, false));
    }

    #[test]
    fn a_reset_or_alert_80_on_the_second_offer_needs_review() {
        let c = Answer::Retry {
            group: Some(SECP256R1),
        };
        for r2 in [
            Err(Fault::Wire(Failure::Closed)),
            Ok(Answer::Alert {
                level: 2,
                description: 80,
            }),
            Err(Fault::Wire(Failure::Timeout)),
        ] {
            let j = tls_second(&c, &r2);
            assert_eq!(j.verdict, R, "{r2:?}");
            assert_eq!(j.chosen.as_deref(), Some("secp256r1"));
        }
        assert!(
            tls_second(
                &c,
                &Ok(Answer::Alert {
                    level: 2,
                    description: 80
                })
            )
            .answered
        );
        assert!(!tls_second(&c, &Err(Fault::Wire(Failure::Timeout))).answered);
    }

    #[test]
    fn alert_70_after_tls12_is_still_not_applied() {
        let j = tls_second(
            &Answer::Hello12 { version: 0x0303 },
            &Ok(Answer::Alert {
                level: 2,
                description: 70,
            }),
        );
        assert_eq!((j.verdict, &j.why), (N, &Why::Tls12));
        assert!(j.action(Lang::Ko).contains("TLS 1.3 을 켜고"));
    }
}
