//! 결과 — 파일(JSON) · 결과 표(CSV)와 화면. JSON 스키마는 이 타입에서 낸다(`cargo xtask schema` →
//! `docs/remedy-net/`).
//!
//! 사람이 읽는 칸(`reason` · `support` · `action` · `gaps` · `limitations`)은 실행 언어로 적힌다. 기계가 읽을
//! 칸(`verdict` · `exit_code` · `protocol` · `answer` · 그룹 · 이름)은 언어와 무관하다. 빈 칸은 `null` 이다.
//!
//! 결과 표는 보기용이다 — 서비스 없음 대상은 싣지 않는다(빈 주소 · 닫힌 포트의 목록이 서브넷의 살아 있는 호스트
//! 지도가 되지 않게). 표 프로그램이 칸을 수식으로 읽지 않게 막는다(OWASP CSV Injection).

use super::hello::{self, alert_name, Answer};
use super::names::group_name;
use super::probe::Fault;
use super::ssh::SshAnswer;
use crate::text::plain;
use crate::url::wire::Failure;
use remedy_report::pad;
use remedy_sdk::i18n::Lang;
use schemars::JsonSchema;
use serde::Serialize;
use std::path::{Path, PathBuf};

/// 이 파일의 꼴 번호 — 옛 입력의 뜻이 바뀌면 오른다(칸을 더하는 것으로는 오르지 않는다 — 코어 1.34.0 의
/// `origin` · `range` · `no_service` · `summary`).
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

/// 대상이 어디서 왔나.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// 명령줄 · 메뉴에 적은 주소.
    Typed,
    /// 목록 파일(`@경로`)의 줄 — 파일의 경로는 싣지 않는다.
    List,
    /// 대역에서 펼친 주소 — `range` 칸에 그 대역.
    Range,
}

/// 서비스 없음 — 대역에서 펼친 주소가 연결 단계에서 끝났다. 이 대상은 합친 판정에 들지 않는다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NoService {
    /// 닫힘 — 연결을 거부했거나(RST) 주소에 닿지 못했다.
    Closed,
    /// 응답 없음 — 연결 맺기 시한 안에 답이 없었다(서버가 없거나 방화벽 · 보안 장비가 막았을 수 있다).
    NoAnswer,
}

/// 대상 수 — 서비스 없음은 판정 셋과 따로 센다.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Summary {
    /// 모든 대상(서비스 없음 포함).
    pub targets: usize,
    pub applied: usize,
    pub not_applied: usize,
    /// 확인 필요 — 서비스 없음은 뺀 수.
    pub review_required: usize,
    /// 서비스 없음 — `closed` + `no_answer`.
    pub no_service: usize,
    pub closed: usize,
    pub no_answer: usize,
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
    /// 서비스 없음 대상을 뺀 나머지로 — 하나라도 미적용이면 미적용, 아니면 하나라도 확인 필요면 확인 필요, 모두
    /// 적용이면 적용. 남은 대상이 없으면(모두 서비스 없음) 확인 필요.
    pub verdict: Verdict,
    /// 이 실행의 종료 코드 — 적용 0 · 미적용 2 · 확인 필요 6(본체 표).
    pub exit_code: u8,
    /// Ctrl+C 나 실행 시한으로 다 돌지 못했다.
    pub interrupted: bool,
    /// 판정마다의 대상 수와 서비스 없음의 수(코어 1.34.0).
    pub summary: Summary,
    /// 모든 대상 — 서비스 없음도 대상마다 싣는다.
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
    /// 대상의 출처 — 같은 주소 · 포트를 적은 쪽과 대역 둘 다에 두면 적은 쪽이다(코어 1.34.0).
    pub origin: Origin,
    /// 대역에서 펼친 주소면 그 대역(`10.0.0.0/24`).
    pub range: Option<String>,
    /// 서비스 없음이면 그 갈래 — 대역에서 펼친 주소에만 있고, 이 대상은 합친 판정에 들지 않는다.
    pub no_service: Option<NoService>,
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

impl NoService {
    pub(crate) fn word(self, lang: Lang) -> &'static str {
        match self {
            NoService::Closed => lang.t("서비스 없음(닫힘)", "no service (closed)"),
            NoService::NoAnswer => lang.t("서비스 없음(응답 없음)", "no service (no answer)"),
        }
    }
}

impl Target {
    /// 화면 · 결과 표의 결과 낱말 — 서비스 없음이면 그 갈래.
    pub(crate) fn word(&self, lang: Lang) -> &'static str {
        match self.no_service {
            Some(k) => k.word(lang),
            None => self.verdict.word(lang),
        }
    }

    fn protocol_name(&self) -> &'static str {
        match self.protocol {
            Protocol::Tls => "TLS",
            Protocol::Ssh => "SSH",
        }
    }
}

impl Summary {
    pub(crate) fn of(targets: &[Target]) -> Summary {
        let mut s = Summary {
            targets: targets.len(),
            ..Summary::default()
        };
        for t in targets {
            match (t.no_service, t.verdict) {
                (Some(k), _) => {
                    s.no_service += 1;
                    match k {
                        NoService::Closed => s.closed += 1,
                        NoService::NoAnswer => s.no_answer += 1,
                    }
                }
                (None, Verdict::Applied) => s.applied += 1,
                (None, Verdict::NotApplied) => s.not_applied += 1,
                (None, Verdict::ReviewRequired) => s.review_required += 1,
            }
        }
        s
    }

    /// 화면의 셈 줄 — 0 인 갈래는 적지 않는다. 예: `대상 12개: 적용 2 · 미적용 1 · 서비스 없음 9(닫힘 9)`.
    pub(crate) fn line(&self, lang: Lang) -> String {
        let mut parts: Vec<String> = Vec::new();
        for (n, ko, en) in [
            (self.applied, "적용", "applied"),
            (self.not_applied, "미적용", "not applied"),
            (self.review_required, "확인 필요", "needs review"),
        ] {
            if n > 0 {
                parts.push(lang.pick(format!("{ko} {n}"), format!("{en} {n}")));
            }
        }
        if self.no_service > 0 {
            let mut inner: Vec<String> = Vec::new();
            for (n, ko, en) in [
                (self.closed, "닫힘", "closed"),
                (self.no_answer, "응답 없음", "no answer"),
            ] {
                if n > 0 {
                    inner.push(lang.pick(format!("{ko} {n}"), format!("{en} {n}")));
                }
            }
            let (n, inner) = (self.no_service, inner.join(" · "));
            parts.push(lang.pick(
                format!("서비스 없음 {n}({inner})"),
                format!("no service {n} ({inner})"),
            ));
        }
        let (total, parts) = (self.targets, parts.join(" · "));
        lang.pick(
            format!("대상 {total}개: {parts}"),
            format!("{total} targets: {parts}"),
        )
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
    let proto = t.protocol_name();
    let mut s = format!("[{n}/{total}] {} ({proto})\n", plain(&t.address, 200));
    s.push_str(&format!("  {} — {}\n", t.word(lang), t.reason));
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

/// 접힌 화면의 진행 한 줄 — 대상이 많은 실행(20개 넘음)은 대상마다 이것만 쓴다.
pub(crate) fn progress(t: &Target, n: usize, total: usize, lang: Lang) -> String {
    format!(
        "[{n}/{total}] {} ({}) {}\n",
        plain(&t.address, 60),
        t.protocol_name(),
        t.word(lang)
    )
}

/// 요약 표에 싣는 줄 수 — 넘는 것은 결과 표에만 있다.
const TABLE_ROWS: usize = 40;

/// 접힌 화면의 요약 표 — 미적용 · 확인 필요 대상만(서비스 없음 · 적용은 셈 줄에). 번호는 진행 줄 · 결과 표의
/// 번호다. 한 줄은 80칸 안이다(ASCII 로 접어도).
pub(crate) fn table(targets: &[Target], lang: Lang) -> String {
    let rows: Vec<(usize, &Target)> = [Verdict::NotApplied, Verdict::ReviewRequired]
        .into_iter()
        .flat_map(|v| {
            targets
                .iter()
                .enumerate()
                .filter(move |(_, t)| t.verdict == v && t.no_service.is_none())
        })
        .collect();
    if rows.is_empty() {
        return String::new();
    }
    let mut s = lang
        .t(
            "살펴볼 대상 — 미적용 · 확인 필요 (번호는 진행 줄 · 결과 표의 번호)\n",
            "To look at — not applied · needs review (No. matches progress lines and table)\n",
        )
        .to_string();
    let head = if lang == Lang::Ko {
        ["번호", "주소", "규약", "결과", "고른 키 교환"]
    } else {
        ["No.", "Address", "Proto", "Result", "Key exchange chosen"]
    };
    s.push_str(&row(head));
    for (i, t) in rows.iter().take(TABLE_ROWS) {
        let no = (i + 1).to_string();
        let addr = plain(&t.address, 28);
        let chosen = plain(t.chosen.as_deref().unwrap_or("-"), 17);
        s.push_str(&row([
            &no,
            &addr,
            t.protocol_name(),
            t.verdict.word(lang),
            &chosen,
        ]));
    }
    if rows.len() > TABLE_ROWS {
        let more = rows.len() - TABLE_ROWS;
        s.push_str(&lang.pick(
            format!("  … 외 {more}개는 결과 표에 있습니다.\n"),
            format!("  … {more} more are in the table.\n"),
        ));
    }
    s
}

fn row(cells: [&str; 5]) -> String {
    let line = format!(
        "  {} {} {} {} {}",
        pad(cells[0], 5),
        pad(cells[1], 30),
        pad(cells[2], 5),
        pad(cells[3], 12),
        cells[4]
    );
    format!("{}\n", line.trim_end())
}

/// 결과 표(CSV) — 서비스 없음을 뺀 대상 하나가 한 줄이다. UTF-8 BOM · CRLF · 모든 칸을 큰따옴표로 감싼다. 머리
/// 줄은 실행 언어다. 번호는 화면 · 결과 파일의 대상 차례(1부터)다.
pub(crate) fn csv(targets: &[Target], lang: Lang) -> Vec<u8> {
    let mut out = vec![0xEF, 0xBB, 0xBF];
    let head: [&str; 10] = if lang == Lang::Ko {
        [
            "번호",
            "주소",
            "규약",
            "출처",
            "결과",
            "고른 키 교환",
            "PQC 지원",
            "까닭",
            "할 일",
            "연결한 IP",
        ]
    } else {
        [
            "No.",
            "Address",
            "Protocol",
            "Source",
            "Result",
            "Key exchange chosen",
            "PQC supported",
            "Reason",
            "Action",
            "Connected IP",
        ]
    };
    push_row(&mut out, &head.map(str::to_string));
    for (i, t) in targets.iter().enumerate() {
        if t.no_service.is_some() {
            continue;
        }
        let pq = match t.pq_supported {
            Some(true) => lang.t("예", "yes"),
            Some(false) => lang.t("아니요", "no"),
            None => "",
        };
        push_row(
            &mut out,
            &[
                (i + 1).to_string(),
                t.address.clone(),
                t.protocol_name().to_string(),
                origin_text(t, lang),
                t.verdict.word(lang).to_string(),
                t.chosen.clone().unwrap_or_default(),
                pq.to_string(),
                t.reason.clone(),
                t.action.clone(),
                t.addresses.join(" "),
            ],
        );
    }
    out
}

fn origin_text(t: &Target, lang: Lang) -> String {
    match (t.origin, t.range.as_deref()) {
        (Origin::Range, Some(r)) => lang.pick(format!("대역 {r}"), format!("range {r}")),
        (Origin::Range, None) => lang.t("대역", "range").to_string(),
        (Origin::List, _) => lang.t("목록", "list").to_string(),
        (Origin::Typed, _) => lang.t("적은 주소", "typed").to_string(),
    }
}

fn push_row(out: &mut Vec<u8>, fields: &[String]) {
    let line: Vec<String> = fields.iter().map(|f| cell(f)).collect();
    out.extend_from_slice(line.join(",").as_bytes());
    out.extend_from_slice(b"\r\n");
}

/// 표 프로그램이 수식으로 읽는 첫 글자 — 반각과 전각.
const FORMULA_LEAD: [char; 11] = [
    '=', '+', '-', '@', '\t', '\r', '\n', '\u{FF1D}', '\u{FF0B}', '\u{FF0D}', '\u{FF20}',
];

/// 칸 하나 — 큰따옴표로 감싸고 안쪽 큰따옴표는 두 번 쓴다. 첫 글자가 수식의 머리면 작은따옴표를 붙인다
/// (서버가 정하는 키 교환 이름 · 목록의 호스트도 지나므로 모든 칸에 건다).
fn cell(s: &str) -> String {
    let body = s.replace('"', "\"\"");
    if s.starts_with(FORMULA_LEAD) {
        format!("\"'{body}\"")
    } else {
        format!("\"{body}\"")
    }
}

/// 결과 파일을 쓴다 — 같은 이름이 있으면 덮지 않는다.
pub(crate) fn save(dir: &Path, report: &Report) -> std::io::Result<PathBuf> {
    crate::output::save_json(dir, "kex", &report.run_id, report)
}

/// 결과 표를 결과 파일 옆에 쓴다 — 같은 실행 번호.
pub(crate) fn save_table(dir: &Path, report: &Report, lang: Lang) -> std::io::Result<PathBuf> {
    crate::output::save_csv(dir, "kex", &report.run_id, &csv(&report.targets, lang))
}
