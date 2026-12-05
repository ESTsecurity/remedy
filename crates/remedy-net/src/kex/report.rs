//! 결과 — 파일(JSON)과 화면. JSON 스키마는 이 타입에서 낸다(`cargo xtask schema` → `docs/remedy-net/`).
//!
//! 사람이 읽는 칸(`reason` · `support` · `action` · `gaps` · `limitations`)은 실행 언어로 적힌다. 기계가 읽을
//! 칸(`verdict` · `exit_code` · `protocol` · `answer` · 그룹 · 이름)은 언어와 무관하다. 빈 칸은 `null` 이다.

use super::hello::{self, alert_name, Answer};
use super::names::group_name;
use super::probe::Fault;
use super::ssh::SshAnswer;
use crate::text::plain;
use crate::url::wire::Failure;
use remedy_sdk::i18n::Lang;
use schemars::JsonSchema;
use serde::Serialize;
use std::path::{Path, PathBuf};

/// 이 파일의 꼴 번호 — 칸의 뜻이 바뀌면 오른다.
pub const SCHEMA_VERSION: u32 = 1;

/// 판정 — 서버가 기본으로 PQC 키 교환을 고르는가.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// 고른다.
    Applied,
    /// 고르지 않는다 — 지원만 하면 `support` 에 그렇게 적는다.
    NotApplied,
    /// 서버의 답으로는 가릴 수 없다.
    ReviewRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tls,
    Ssh,
}

/// 연결이 무엇을 제시했나.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Offer {
    /// TLS 연결 1 — 보통 클라이언트 꼴.
    Common,
    /// TLS 연결 2 — X25519MLKEM768 만.
    PqOnly,
    /// SSH 식별 줄.
    Ssh,
}

/// 받은 것.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AnswerKind {
    ServerHello,
    HelloRetry,
    ServerHello12,
    Downgrade,
    Alert,
    KexInit,
    NotAllowed,
    Disconnect,
    NotSsh2,
    NotTls,
    Malformed,
    TooLarge,
    Truncated,
    Closed,
    Timeout,
    Refused,
    Dns,
    Stopped,
    Cancelled,
    Failed,
}

/// `remedy-net kex` 한 번의 결과.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Report {
    pub schema_version: u32,
    pub tool: Tool,
    /// `kex`.
    pub command: String,
    /// `20261110T031000Z-<16자리 16진수>` — 파일 이름에도 들어간다.
    pub run_id: String,
    /// 사람이 읽는 칸의 언어 — `ko` · `en`.
    pub language: String,
    /// RFC 3339 UTC.
    pub started_at: String,
    pub finished_at: String,
    pub consent: Consent,
    pub basis: Basis,
    /// 하나라도 미적용이면 미적용, 아니면 하나라도 확인 필요면 확인 필요, 모두 적용이면 적용. 대상이 없으면 확인 필요.
    pub verdict: Verdict,
    /// 이 실행의 종료 코드 — 적용 0 · 미적용 2 · 확인 필요 6(본체 표).
    pub exit_code: u8,
    /// Ctrl+C 나 실행 시한으로 다 돌지 못했다.
    pub interrupted: bool,
    pub targets: Vec<Target>,
    pub usage: Usage,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Tool {
    /// `remedy-net`.
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Consent {
    pub terms_version: String,
    /// RFC 3339 UTC.
    pub accepted_at: String,
    /// `prompt`(물어서) · `flag`(`--consent y`).
    pub via: String,
}

/// 적용으로 센 것 — 엔진의 상수다.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Basis {
    /// TLS 에서 적용으로 세는 그룹.
    pub tls_applied: Vec<String>,
    /// SSH 에서 적용으로 세는 키 교환.
    pub ssh_applied: Vec<String>,
    /// SSH 의 기준 클라이언트.
    pub ssh_reference: String,
    /// 기준 클라이언트의 키 교환 차례.
    pub ssh_reference_kex: Vec<String>,
}

/// 주소 하나.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
pub struct Target {
    /// `kex:` + SHA-256(`tls:host:port` · `ssh:host:port`).
    pub id: String,
    /// `host:port` — IPv6 는 `[주소]:port`.
    pub address: String,
    pub protocol: Protocol,
    pub verdict: Verdict,
    pub reason: String,
    /// 지원 줄 — 미적용인데 PQC 를 받는 서버일 때만.
    pub support: Option<String>,
    pub action: String,
    /// 서버가 기본으로 고른 것 — TLS 그룹 · SSH 키 교환 이름.
    pub chosen: Option<String>,
    /// PQC 를 받는가 — 근거가 없으면 `null`.
    pub pq_supported: Option<bool>,
    /// 서버가 받은 PQC 이름.
    pub pq_names: Vec<String>,
    /// 연결마다 하나(0 ~ 2).
    pub exchanges: Vec<Exchange>,
    /// SSH 서버 KEXINIT 의 첫 목록 — 인쇄 가능한 ASCII · 이름당 64자로 거른 앞 64개.
    pub server_kex: Vec<String>,
    /// 서버가 보낸 키 교환 이름 수 — `server_kex` 를 64개로 자르기 전. KEXINIT 을 받지 않았으면 0.
    pub server_kex_total: usize,
    /// 실제로 연결한 상대 IP(차례대로).
    pub addresses: Vec<String>,
    /// 서버가 판정에 쓴 답을 보냈는가 — 연결 실패 · 시간 초과 · 받기 전 끊김 · 중단이면 거짓.
    pub answered: bool,
    /// 중단 · 상한으로 보지 못한 것.
    pub gaps: Vec<String>,
}

/// 연결 한 번.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Exchange {
    pub offer: Offer,
    pub answer: AnswerKind,
    /// `1.3` · `1.2` — TLS ServerHello 일 때만.
    pub version: Option<String>,
    /// 서버가 고른 그룹 — ServerHello · HelloRetryRequest 일 때만.
    pub group: Option<String>,
    /// 경보 번호.
    pub alert: Option<u8>,
}

#[derive(Debug, Clone, Default, Serialize, JsonSchema)]
pub struct Usage {
    /// 맡은 연결 수 — 연결하지 못하고 끝난 것도 센다.
    pub connections: u32,
    /// 상한에 걸린 것.
    pub stops: Vec<String>,
}

/// 결과 파일의 `server_kex` 에 싣는 이름 수.
pub(crate) const MAX_SERVER_KEX: usize = 64;
/// 화면에 적는 서버 키 교환 이름 수.
const SHOWN_SERVER_KEX: usize = 8;

impl Verdict {
    pub(crate) fn word(self, lang: Lang) -> &'static str {
        match self {
            Verdict::Applied => lang.t("적용", "applied"),
            Verdict::NotApplied => lang.t("미적용", "not applied"),
            Verdict::ReviewRequired => lang.t("확인 필요", "needs review"),
        }
    }
}

impl Exchange {
    fn new(offer: Offer, answer: AnswerKind) -> Exchange {
        Exchange {
            offer,
            answer,
            version: None,
            group: None,
            alert: None,
        }
    }

    pub(crate) fn tls(offer: hello::Offer, r: &Result<Answer, Fault>) -> Exchange {
        let offer = match offer {
            hello::Offer::Common => Offer::Common,
            hello::Offer::PqOnly => Offer::PqOnly,
        };
        let a = match *r {
            Ok(a) => a,
            Err(f) => return Exchange::new(offer, fault_kind(f)),
        };
        let mut e = Exchange::new(offer, AnswerKind::ServerHello);
        match a {
            Answer::Hello13 { group } => {
                e.version = Some("1.3".to_string());
                e.group = Some(group_name(group));
            }
            Answer::Retry { group } => {
                e.answer = AnswerKind::HelloRetry;
                e.version = Some("1.3".to_string());
                e.group = group.map(group_name);
            }
            Answer::Hello12 { version } => {
                e.answer = AnswerKind::ServerHello12;
                e.version = Some(version_name(version).trim_start_matches("TLS ").to_string());
            }
            Answer::Downgrade => {
                e.answer = AnswerKind::Downgrade;
                e.version = Some("1.2".to_string());
            }
            Answer::Alert { description, .. } => {
                e.answer = AnswerKind::Alert;
                e.alert = Some(description);
            }
        }
        e
    }

    pub(crate) fn ssh(r: &Result<SshAnswer, Fault>) -> Exchange {
        let kind = match r {
            Ok(SshAnswer::KexInit { .. }) => AnswerKind::KexInit,
            Ok(SshAnswer::NotAllowed) => AnswerKind::NotAllowed,
            Ok(SshAnswer::Disconnect) => AnswerKind::Disconnect,
            Ok(SshAnswer::NotSsh2) => AnswerKind::NotSsh2,
            Err(f) => fault_kind(*f),
        };
        Exchange::new(Offer::Ssh, kind)
    }

    /// 화면의 연결 줄 — 이름표와 받은 것.
    fn line(&self, lang: Lang) -> String {
        let label = match self.offer {
            Offer::Common => lang.t(
                "연결 1(보통 클라이언트 꼴)",
                "connection 1 (typical client)",
            ),
            Offer::PqOnly => lang.t(
                "연결 2(X25519MLKEM768 만)",
                "connection 2 (X25519MLKEM768 only)",
            ),
            Offer::Ssh => lang.t("연결(SSH)", "connection (SSH)"),
        };
        format!("{label}: {}", self.short(lang))
    }

    /// 받은 것의 짧은 말 — 문장이 아니다.
    pub(crate) fn short(&self, lang: Lang) -> String {
        let group = self.group.as_deref();
        match self.answer {
            AnswerKind::ServerHello => format!("TLS 1.3 · {}", group.unwrap_or("-")),
            AnswerKind::HelloRetry => match group {
                Some(g) => format!("HRR · {g}"),
                None => lang.t("HRR · 그룹 없음", "HRR · no group").to_string(),
            },
            AnswerKind::ServerHello12 => match self.version.as_deref() {
                Some(v) if v.starts_with("SSL") => v.to_string(),
                Some(v) => format!("TLS {v}"),
                None => "TLS".to_string(),
            },
            AnswerKind::Alert => {
                let d = self.alert.unwrap_or(0);
                lang.pick(
                    format!("경보 {d} {}", alert_name(d)),
                    format!("alert {d} {}", alert_name(d)),
                )
            }
            kind => kind_short(kind, lang).to_string(),
        }
    }
}

/// supported_versions 가 없는 ServerHello 의 판.
fn version_name(version: u16) -> &'static str {
    match version {
        0x0300 => "SSL 3.0",
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        _ => "TLS 1.2",
    }
}

fn kind_short(kind: AnswerKind, lang: Lang) -> &'static str {
    match kind {
        AnswerKind::Downgrade => lang.t("TLS 1.2 · 하향 표시", "TLS 1.2 · downgrade mark"),
        AnswerKind::KexInit => "KEXINIT",
        AnswerKind::NotAllowed => lang.t("연결 제한", "connection limit"),
        AnswerKind::Disconnect => "SSH_MSG_DISCONNECT",
        AnswerKind::NotSsh2 => lang.t("SSH 2 아님", "not SSH 2"),
        AnswerKind::NotTls => lang.t("TLS 아님", "not TLS"),
        AnswerKind::Malformed => lang.t("형식 오류", "malformed"),
        AnswerKind::TooLarge => lang.t("상한 초과", "over the limit"),
        AnswerKind::Truncated | AnswerKind::Closed => lang.t("끊김", "closed"),
        AnswerKind::Timeout => lang.t("시간 초과", "timed out"),
        AnswerKind::Refused => lang.t("연결 거부", "refused"),
        AnswerKind::Dns => lang.t("DNS 실패", "DNS failure"),
        // 연결은 맺었고, 멈춘 서버의 IP 라 아무것도 보내지 않고 닫았다.
        AnswerKind::Stopped => lang.t("보내지 않음", "nothing sent"),
        // 연결한 뒤에도 온다 — 연결했는지를 단정하지 않는다.
        AnswerKind::Cancelled => lang.t("멈춤", "stopped"),
        _ => lang.t("연결 실패", "connection failed"),
    }
}

fn fault_kind(f: Fault) -> AnswerKind {
    match f {
        Fault::Truncated => AnswerKind::Truncated,
        Fault::NotTls { .. } => AnswerKind::NotTls,
        Fault::Malformed => AnswerKind::Malformed,
        Fault::TooLarge => AnswerKind::TooLarge,
        Fault::Local => AnswerKind::Failed,
        Fault::Wire(w) => match w {
            Failure::Closed => AnswerKind::Closed,
            Failure::Timeout => AnswerKind::Timeout,
            Failure::Refused => AnswerKind::Refused,
            Failure::Dns => AnswerKind::Dns,
            Failure::Stopped => AnswerKind::Stopped,
            Failure::Cancelled => AnswerKind::Cancelled,
            _ => AnswerKind::Failed,
        },
    }
}

/// 화면의 한 덩이 — 주소 하나.
pub(crate) fn render(t: &Target, n: usize, total: usize, lang: Lang) -> String {
    let proto = match t.protocol {
        Protocol::Tls => "TLS",
        Protocol::Ssh => "SSH",
    };
    let mut s = format!("[{n}/{total}] {} ({proto})\n", plain(&t.address, 200));
    s.push_str(&format!("  {} — {}\n", t.verdict.word(lang), t.reason));
    if let Some(line) = &t.support {
        s.push_str(&format!("  · {line}\n"));
    }
    for e in t
        .exchanges
        .iter()
        .filter(|e| e.answer != AnswerKind::KexInit)
    {
        s.push_str(&format!("  · {}\n", e.line(lang)));
    }
    if !t.server_kex.is_empty() {
        let line = server_kex_line(&t.server_kex, t.server_kex_total, lang);
        s.push_str(&format!("  · {line}\n"));
    }
    // 손대지 못한 주소는 멈춘 까닭이 곧 까닭이자 보지 못한 것이다 — 같은 문장을 두 번 세우지 않는다.
    for g in t.gaps.iter().filter(|g| **g != t.reason) {
        s.push_str(&format!("  · {g}\n"));
    }
    s.push_str(&format!("  {}: {}\n", lang.t("할 일", "next"), t.action));
    s
}

/// 서버의 키 교환 목록 — 앞 8개까지. 남이 보낸 글자라 한 번 더 거른다. `total` 은 64개로 자르기 전의 수다.
fn server_kex_line(names: &[String], total: usize, lang: Lang) -> String {
    let shown: Vec<String> = names
        .iter()
        .take(SHOWN_SERVER_KEX)
        .map(|n| plain(n, 64))
        .collect();
    let mut list = shown.join(", ");
    if total > SHOWN_SERVER_KEX {
        list.push_str(&lang.pick(
            format!(", … (모두 {total}개)"),
            format!(", … ({total} in all)"),
        ));
    }
    format!(
        "{}: {list}",
        lang.t("서버의 키 교환 목록", "server key exchanges")
    )
}

/// 결과 파일을 쓴다 — 같은 이름이 있으면 덮지 않는다.
pub(crate) fn save(dir: &Path, report: &Report) -> std::io::Result<PathBuf> {
    crate::output::save_json(dir, "kex", &report.run_id, report)
}
