//! 점검할 주소 — `https://호스트[:포트]` · `호스트[:포트]` 는 TLS(기본 443), `ssh://호스트[:포트]` 는 SSH(기본 22).
//! 코어 1.34.0 부터 사설 대역(`10.0.0.0/24` · `ssh://10.0.0.0/24:2222` — [`super::range`])과 목록 파일(`@경로`)도
//! 받는다.
//!
//! 사용자가 적은 것만 연다. 경로 · 쿼리 · 계정 이름은 받지 않는다 — 키 교환에는 호스트와 포트만 쓰고, 계정 ·
//! 토큰이 결과 파일에 남지 않게 한다. 거절 문장에 적은 값을 되풀이하지 않는다(목록 파일은 줄 번호만 댄다).
//!
//! 펼치기는 검사하는 자리에서 **한 번만** 한다 — 펼친 대상([`Plan`])을 점검까지 그대로 넘기므로, 검사한 뒤 목록
//! 파일이 바뀌어도 대상은 그대로다. 대상 수는 줄마다 펼치기 전에 누계해, 상한을 넘는 첫 줄에서 거절한다.

use super::hello::sni_for;
use super::pace::MAX_TARGETS;
use super::range::{self, Cidr};
use crate::ask::{lines, Prompt};
use crate::url::input::{canonical, server_host, split_authority, InputError as UrlInputError};
use crate::url::wire::Peer;
use remedy_sdk::i18n::{plain, Lang};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::net::{IpAddr, Ipv4Addr};

/// 어느 규약으로 묻는가.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Proto {
    Tls,
    Ssh,
}

/// 대상이 어디서 왔나 — 적은 주소 · 목록 파일의 줄 · 대역에서 펼친 주소.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    Typed,
    List,
    Range(Cidr),
}

impl Source {
    pub(crate) fn is_range(self) -> bool {
        matches!(self, Source::Range(_))
    }
}

/// 검사를 마친 주소 하나.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Endpoint {
    pub(crate) proto: Proto,
    /// 소문자. IPv6 는 괄호 없이.
    pub(crate) host: String,
    /// 호스트가 IP 로 적혔으면 그 주소 — 이름 풀이를 하지 않는다.
    pub(crate) ip: Option<IpAddr>,
    pub(crate) port: u16,
    pub(crate) source: Source,
}

/// 거절 사유. 문장은 주소를 담지 않는다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InputError {
    Blank,
    Credentials,
    Path,
    Scheme,
    Syntax,
    Port,
    NonAscii,
    /// 대역의 시작 주소가 대역의 첫 주소가 아니다(`10.0.0.5/24`).
    RangeStart,
    /// 사설 셋 · 127/8 밖의 대역 · IPv6 대역.
    RangeScope,
    /// 대역에 프린터 포트(9100~9107).
    RangePrinter,
}

/// 대역에 쓸 수 없는 포트 — 프린터가 받은 바이트를 그대로 인쇄한다(nmap 의 기본 Exclude 와 같다).
const PRINTER_PORTS: std::ops::RangeInclusive<u16> = 9100..=9107;

impl InputError {
    #[cfg(test)]
    pub(crate) const ALL: [InputError; 10] = [
        InputError::Blank,
        InputError::Credentials,
        InputError::Path,
        InputError::Scheme,
        InputError::Syntax,
        InputError::Port,
        InputError::NonAscii,
        InputError::RangeStart,
        InputError::RangeScope,
        InputError::RangePrinter,
    ];

    pub(crate) fn message(self, lang: Lang) -> &'static str {
        match self {
            InputError::Blank => lang.t(
                "빈 주소, 앞뒤 공백이나 제어 문자가 있는 주소는 쓸 수 없습니다.",
                "an empty address, or one with surrounding spaces or control characters, is not accepted.",
            ),
            InputError::Credentials => lang.t(
                "계정 이름이 들어간 주소는 쓸 수 없습니다 — 호스트와 포트만 적으십시오.",
                "an address with a user name is not accepted — give only the host and port.",
            ),
            InputError::Path => lang.t(
                "경로 · 쿼리는 받지 않습니다 — 호스트와 포트만 적으십시오.",
                "paths and queries are not accepted — give only the host and port.",
            ),
            InputError::Scheme => lang.t(
                "https://, ssh:// 또는 스킴 없이 호스트[:포트] 만 쓸 수 있습니다.",
                "only https://, ssh:// or a bare host[:port] is accepted.",
            ),
            InputError::Syntax => lang.t(
                "주소 형식이 잘못됐습니다.",
                "the address is malformed.",
            ),
            InputError::Port => lang.t(
                "포트는 1~65535 의 숫자여야 합니다.",
                "the port must be a number from 1 to 65535.",
            ),
            InputError::NonAscii => lang.t(
                "호스트에 ASCII 가 아닌 글자가 있습니다 — 국제화 도메인은 xn-- 꼴(punycode)로 적으십시오.",
                "the host has non-ASCII characters — write internationalized domains in xn-- (punycode) form.",
            ),
            InputError::RangeStart => lang.t(
                "대역은 10.0.0.0/24 처럼 대역의 첫 주소로 적어야 합니다.",
                "write a range from its first address, like 10.0.0.0/24.",
            ),
            InputError::RangeScope => lang.t(
                "대역은 IPv4 사설 대역(10/8 · 172.16/12 · 192.168/16)과 127/8 안만 펼칩니다 — 그 밖의 주소는 하나씩 적으십시오.",
                "only IPv4 private ranges (10/8 · 172.16/12 · 192.168/16) and 127/8 are expanded — give other addresses one by one.",
            ),
            InputError::RangePrinter => lang.t(
                "대역에는 프린터가 쓰는 포트 9100~9107 을 쓸 수 없습니다 — 프린터는 받은 바이트를 그대로 인쇄할 수 있습니다.",
                "ports 9100-9107, which printers use, cannot be used with a range — a printer may print the bytes it receives.",
            ),
        }
    }
}

fn default_port(proto: Proto) -> u16 {
    match proto {
        Proto::Tls => 443,
        Proto::Ssh => 22,
    }
}

impl Endpoint {
    /// 주소 하나(적은 주소). 대역 · 목록은 [`Plan::add`] 가 가른다 — 여기서는 '/' 가 든 입력을 경로로 거절한다.
    pub(crate) fn parse(raw: &str) -> Result<Endpoint, InputError> {
        if raw.is_empty() || raw.trim() != raw || raw.chars().any(char::is_control) {
            return Err(InputError::Blank);
        }
        if raw.contains('@') {
            return Err(InputError::Credentials);
        }
        if raw.contains(['?', '#']) {
            return Err(InputError::Path);
        }
        let (proto, rest) = match raw.split_once("://") {
            Some((scheme, rest)) => match scheme.to_ascii_lowercase().as_str() {
                "https" => (Proto::Tls, rest),
                "ssh" => (Proto::Ssh, rest),
                _ => return Err(InputError::Scheme),
            },
            None => (Proto::Tls, raw),
        };
        // 브라우저에서 옮긴 `https://host/` 의 끝 '/' 하나는 받는다.
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.contains('/') {
            return Err(InputError::Path);
        }
        let (host, ip, port) =
            split_authority(authority, default_port(proto)).map_err(|e| match e {
                UrlInputError::Port => InputError::Port,
                UrlInputError::NonAscii => InputError::NonAscii,
                _ => InputError::Syntax,
            })?;
        Ok(Endpoint {
            proto,
            host,
            ip,
            port,
            source: Source::Typed,
        })
    }

    /// 대역에서 펼친 주소 하나.
    fn expanded(proto: Proto, ip: Ipv4Addr, port: u16, cidr: Cidr) -> Endpoint {
        Endpoint {
            proto,
            host: ip.to_string(),
            ip: Some(IpAddr::V4(ip)),
            port,
            source: Source::Range(cidr),
        }
    }

    fn tag(&self) -> &'static str {
        match self.proto {
            Proto::Tls => "tls",
            Proto::Ssh => "ssh",
        }
    }

    /// 중복을 가리는 값 — `tls:host:port`. 호스트는 소문자, IP 는 한 꼴(`::ffff:` 접기), IPv6 는 괄호.
    pub(crate) fn key(&self) -> String {
        let host = match self.ip.map(canonical) {
            Some(IpAddr::V6(v6)) => format!("[{v6}]"),
            Some(v4) => v4.to_string(),
            None => self.host.trim_end_matches('.').to_string(),
        };
        format!("{}:{host}:{}", self.tag(), self.port)
    }

    /// 화면 · 결과 파일에 내는 꼴 — `host:port` · `[v6]:port`.
    pub(crate) fn address(&self) -> String {
        match self.ip {
            Some(IpAddr::V6(v6)) => format!("[{v6}]:{}", self.port),
            _ => format!("{}:{}", self.host, self.port),
        }
    }

    /// 연결을 멈춘 서버를 알아보는 이름 — url 과 같은 꼴(규약 · 포트 무관).
    pub(crate) fn server_host(&self) -> String {
        server_host(&self.host)
    }

    pub(crate) fn sni(&self) -> Option<&str> {
        sni_for(&self.host, self.ip)
    }

    pub(crate) fn peer(&self) -> Peer<'_> {
        Peer {
            host: &self.host,
            ip: self.ip,
            port: self.port,
        }
    }
}

/// 한 줄(명령줄 낱말 · 묻는 줄 · 목록 파일의 줄)이 뜻하는 것.
enum Entry {
    One(Endpoint),
    Range { proto: Proto, cidr: Cidr, port: u16 },
}

impl Entry {
    /// 펼치기 전에 센 대상 수.
    fn count(&self) -> u64 {
        match self {
            Entry::One(_) => 1,
            Entry::Range { cidr, .. } => cidr.hosts(),
        }
    }

    /// 대역 꼴(`[ssh://]A.B.C.D/N[:포트]`)이면 대역, 아니면 주소 하나. `https://` 에는 대역을 받지 않는다(지금처럼
    /// 경로로 거절된다).
    fn parse(raw: &str, source: Source) -> Result<Entry, InputError> {
        if raw.is_empty() || raw.trim() != raw || raw.chars().any(char::is_control) {
            return Err(InputError::Blank);
        }
        if !raw.contains(['@', '?', '#']) {
            let split = match raw.split_once("://") {
                Some((scheme, rest)) if scheme.eq_ignore_ascii_case("ssh") => {
                    Some((Proto::Ssh, rest))
                }
                Some(_) => None,
                None => Some((Proto::Tls, raw)),
            };
            if let Some((proto, rest)) = split {
                if let Some(r) = range::parse(rest, default_port(proto)) {
                    let (cidr, port) = r?;
                    if PRINTER_PORTS.contains(&port) {
                        return Err(InputError::RangePrinter);
                    }
                    return Ok(Entry::Range { proto, cidr, port });
                }
            }
        }
        let mut ep = Endpoint::parse(raw)?;
        ep.source = source;
        Ok(Entry::One(ep))
    }
}

/// 펼친 요약의 한 줄 — 대역 하나 또는 목록 파일 하나.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Group {
    kind: GroupKind,
    /// 펼친 대상 수(중복 포함).
    count: usize,
    first: String,
    last: String,
    /// 목록 파일의 공인 IP 주소 수.
    public: usize,
    /// 목록 파일의 호스트 이름 수.
    names: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GroupKind {
    Range {
        proto: Proto,
        cidr: Cidr,
        port: u16,
    },
    /// 몇 번째 목록 파일인가(1부터) — 경로는 싣지 않는다.
    List(usize),
}

impl Group {
    fn new(kind: GroupKind) -> Group {
        Group {
            kind,
            count: 0,
            first: String::new(),
            last: String::new(),
            public: 0,
            names: 0,
        }
    }

    /// 펼친 대상 하나를 센다 — 대역은 IP 만(포트는 줄 머리에 있다), 목록은 `호스트:포트` 로 첫 · 끝을 적는다.
    fn take(&mut self, ep: &Endpoint) {
        let shown = match self.kind {
            GroupKind::Range { .. } => ep.host.clone(),
            GroupKind::List(_) => ep.address(),
        };
        if self.count == 0 {
            self.first = shown.clone();
        }
        self.last = shown;
        self.count += 1;
        if ep.source == Source::List {
            match ep.ip {
                Some(ip) if public(ip) => self.public += 1,
                Some(_) => {}
                None => self.names += 1,
            }
        }
    }

    fn line(&self, lang: Lang) -> String {
        let (first, last) = (plain(&self.first, 60), plain(&self.last, 60));
        let count = self.count;
        match self.kind {
            GroupKind::Range { proto, cidr, port } => {
                let p = match proto {
                    Proto::Tls => "TLS",
                    Proto::Ssh => "SSH",
                };
                lang.pick(
                    format!("  대역 {cidr} ({p} {port}): {count}개 · {first} ~ {last}"),
                    format!("  range {cidr} ({p} {port}): {count} · {first} ~ {last}"),
                )
            }
            GroupKind::List(n) => {
                let (public, names) = (self.public, self.names);
                lang.pick(
                    format!("  목록 {n}: {count}개 · {first} ~ {last} · 공인 주소 {public}개 · 이름 {names}개"),
                    format!("  list {n}: {count} · {first} ~ {last} · public addresses {public} · names {names}"),
                )
            }
        }
    }
}

/// 사설 · 루프백 · 링크 로컬 · 공유(100.64/10) · 미지정 밖의 주소 — 펼친 요약에서 공인 주소로 센다.
fn public(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(v4) => {
            let shared = v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64;
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || shared)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || seg & 0xFE00 == 0xFC00
                || seg & 0xFFC0 == 0xFE80)
        }
    }
}

/// 검사를 마친 대상 목록 — 중복은 한 번(같은 주소 · 포트를 적은 쪽과 대역 둘 다에 있으면, 차례와 상관없이 적은
/// 쪽 출처가 이긴다).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Plan {
    pub(crate) targets: Vec<Endpoint>,
    groups: Vec<Group>,
    /// 대상이 놓인 자리 — [`Endpoint::key`] 로.
    index: HashMap<String, usize>,
    /// 펼치기 전에 센 대상 수의 누계(중복 포함) — 상한과 견준다.
    counted: u64,
    /// 대역 · 목록 밖에서 적은 주소의 수.
    typed: usize,
    lists: usize,
}

impl Plan {
    #[cfg(test)]
    pub(crate) fn of(targets: Vec<Endpoint>) -> Plan {
        let mut p = Plan::default();
        for ep in targets {
            p.counted += 1;
            p.push(ep);
        }
        p
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }

    /// 대역이나 목록 파일이 들었다 — 연결하기 전에 펼친 요약을 낸다.
    pub(crate) fn expanded(&self) -> bool {
        !self.groups.is_empty()
    }

    /// 한 줄(명령줄 낱말 · 묻는 줄)을 더한다. 틀리면 아무것도 더하지 않는다.
    pub(crate) fn add(&mut self, raw: &str, lang: Lang) -> Result<(), Cow<'static, str>> {
        if let Some(path) = raw.strip_prefix('@') {
            return self.add_list(path, lang);
        }
        let entry = Entry::parse(raw, Source::Typed).map_err(|e| Cow::Borrowed(e.message(lang)))?;
        if self.counted + entry.count() > MAX_TARGETS as u64 {
            return Err(Cow::Borrowed(too_many(lang)));
        }
        self.counted += entry.count();
        match entry {
            Entry::One(ep) => {
                self.typed += 1;
                self.push(ep);
            }
            Entry::Range { proto, cidr, port } => {
                let mut group = Group::new(GroupKind::Range { proto, cidr, port });
                for ip in cidr.addresses() {
                    let ep = Endpoint::expanded(proto, ip, port, cidr);
                    group.take(&ep);
                    self.push(ep);
                }
                self.groups.push(group);
            }
        }
        Ok(())
    }

    /// 목록 파일 — 모든 줄을 검사하고, 하나라도 틀리면 아무것도 더하지 않는다.
    fn add_list(&mut self, path: &str, lang: Lang) -> Result<(), Cow<'static, str>> {
        let lines = crate::output::read_list(path, lang).map_err(Cow::Owned)?;
        let mut counted = self.counted;
        let mut taken = Vec::new();
        let mut group = Group::new(GroupKind::List(self.lists + 1));
        for (no, line) in lines {
            if line.starts_with('@') {
                return Err(Cow::Owned(at_line(no, nested(lang), lang)));
            }
            let entry = Entry::parse(&line, Source::List)
                .map_err(|e| Cow::Owned(at_line(no, e.message(lang), lang)))?;
            counted += entry.count();
            if counted > MAX_TARGETS as u64 {
                return Err(Cow::Owned(list_too_many(no, lang)));
            }
            match entry {
                Entry::One(ep) => taken.push(ep),
                Entry::Range { proto, cidr, port } => taken.extend(
                    cidr.addresses()
                        .map(|ip| Endpoint::expanded(proto, ip, port, cidr)),
                ),
            }
        }
        if taken.is_empty() {
            return Err(Cow::Borrowed(lang.t(
                "목록 파일에 점검할 주소가 없습니다.",
                "the list file has no address to check.",
            )));
        }
        self.counted = counted;
        self.lists += 1;
        for ep in taken {
            group.take(&ep);
            self.push(ep);
        }
        self.groups.push(group);
        Ok(())
    }

    fn push(&mut self, ep: Endpoint) {
        let key = ep.key();
        match self.index.get(&key) {
            Some(&i) => {
                let slot = &mut self.targets[i];
                if slot.source.is_range() && !ep.source.is_range() {
                    slot.source = ep.source;
                }
            }
            None => {
                self.index.insert(key, self.targets.len());
                self.targets.push(ep);
            }
        }
    }

    /// 연결하기 전에 내는 펼친 요약 — 대역 · 목록마다 수와 첫 · 끝 주소, 합계, 시한.
    pub(crate) fn summary(&self, lang: Lang) -> String {
        let mut s = lang
            .t(
                "펼친 대상 — 연결하기 전에 확인하십시오.\n",
                "Expanded targets — review them before connecting.\n",
            )
            .to_string();
        for g in &self.groups {
            s.push_str(&g.line(lang));
            s.push('\n');
        }
        if self.typed > 0 {
            let n = self.typed;
            s.push_str(&lang.pick(
                format!("  적은 주소: {n}개\n"),
                format!("  addresses typed: {n}\n"),
            ));
        }
        let total = self.targets.len();
        s.push_str(&lang.pick(
            format!("  합계: 대상 {total}개 (같은 주소 · 포트는 한 번)\n"),
            format!("  total: {total} targets (the same address and port once)\n"),
        ));
        s.push_str(long_run(lang));
        s.push('\n');
        s
    }
}

/// 펼친 요약의 끝 줄 — 오래 걸리는 실행은 시한에서 멈춘다.
pub(crate) fn long_run(lang: Lang) -> &'static str {
    lang.t(
        "  연결은 2초 간격으로 하나씩 맺습니다 — 오래 걸리면 35분에서 멈추고 그때까지의 결과를 냅니다.",
        "  Connections are made one at a time, 2 seconds apart — a long run stops at 35 minutes and reports what it has.",
    )
}

pub(crate) fn too_many(lang: Lang) -> &'static str {
    lang.t(
        "대상은 펼친 것까지 모두 512개까지입니다 — 대역을 좁히거나 나눠 점검하십시오.",
        "at most 512 targets can be checked, counting expanded ones — narrow the range or split the check.",
    )
}

pub(crate) fn nested(lang: Lang) -> &'static str {
    lang.t(
        "목록 파일 안에는 다른 목록 파일(@)을 적을 수 없습니다.",
        "a list file cannot name another list file (@).",
    )
}

/// 목록 파일의 줄 번호를 붙인 거절 — 줄의 글은 되풀이하지 않는다.
pub(crate) fn at_line(no: usize, why: &str, lang: Lang) -> String {
    lang.pick(
        format!("목록 파일 {no}번째 줄: {why}"),
        format!("list file line {no}: {why}"),
    )
}

pub(crate) fn list_too_many(no: usize, lang: Lang) -> String {
    lang.pick(
        format!("목록 파일 {no}번째 줄에서 대상이 512개를 넘었습니다 — 대역을 좁히거나 나눠 점검하십시오."),
        format!("the targets passed 512 at line {no} of the list file — narrow the range or split the check."),
    )
}

/// `--ask` — 주소 · 대역 · 목록 파일을 한 줄에 하나씩 받는다. 하나도 받지 못했으면 빈 계획.
pub(crate) fn addresses(lang: Lang, input: &mut dyn BufRead, out: &mut dyn Write) -> Plan {
    let prompt = Prompt {
        intro: lang.t(
            "점검할 주소를 한 줄에 하나씩 적으십시오. 다 적었으면 빈 줄에서 Enter 를 누릅니다 (대상 512개까지).",
            "Type the addresses to check, one per line. Press Enter on an empty line when done (up to 512 targets).",
        ),
        example: lang.t(
            "  TLS 는 호스트[:포트] 또는 https://호스트, SSH 는 ssh://호스트[:포트] 로 적습니다 — 예: www.example.com · ssh://192.0.2.10\n  사설 대역(예: 10.0.0.0/24 · ssh://10.0.0.0/24:2222)과 목록 파일(@전체 경로 — 한 줄에 주소나 대역 하나)도 받습니다.",
            "  TLS: host[:port] or https://host; SSH: ssh://host[:port] — e.g. www.example.com · ssh://192.0.2.10\n  Private ranges (e.g. 10.0.0.0/24 · ssh://10.0.0.0/24:2222) and list files (@full path — one address or range per line) are accepted too.",
        ),
        label: lang.t("주소", "Address"),
    };
    let plan = RefCell::new(Plan::default());
    let check = |s: &str| plan.borrow_mut().add(s, lang);
    let _ = lines(lang, &prompt, MAX_TARGETS, &check, input, out);
    plan.into_inner()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ep(raw: &str) -> Endpoint {
        Endpoint::parse(raw).unwrap_or_else(|e| panic!("{raw}: {e:?}"))
    }

    #[test]
    fn addresses_take_three_forms() {
        let e = ep("https://Www.Example.com");
        assert_eq!(
            (e.proto, e.host.as_str(), e.port),
            (Proto::Tls, "www.example.com", 443)
        );
        assert_eq!(ep("www.example.com:8443").port, 8443);
        assert_eq!(ep("www.example.com").proto, Proto::Tls);
        assert_eq!(ep("HTTPS://www.example.com/").port, 443);
        let s = ep("ssh://192.0.2.10");
        assert_eq!((s.proto, s.port), (Proto::Ssh, 22));
        assert_eq!(s.ip, "192.0.2.10".parse().ok());
        let v6 = ep("ssh://[::1]:2222");
        assert_eq!((v6.port, v6.address()), (2222, "[::1]:2222".to_string()));
        assert_eq!(v6.key(), "ssh:[::1]:2222");
        // 같은 서버의 두 꼴은 같은 값으로 가린다.
        assert_eq!(ep("[::ffff:192.0.2.1]").key(), ep("192.0.2.1:443").key());
        assert_eq!(
            ep("https://WWW.example.com:443/").key(),
            ep("www.example.com").key()
        );
        assert_ne!(ep("ssh://h.example:443").key(), ep("h.example").key());
        assert_eq!(ep("h.example").sni(), Some("h.example"));
        assert_eq!(ep("192.0.2.1").sni(), None);
    }

    #[test]
    fn refusals_never_repeat_the_address() {
        let cases = [
            ("ssh://MOCK_USER@h.example", InputError::Credentials),
            ("https://h.example/x?MOCK_TOKEN", InputError::Path),
            ("https://h.example/MOCK_PATH", InputError::Path),
            ("http://h.example", InputError::Scheme),
            ("ftp://h.example", InputError::Scheme),
            ("h.example:0", InputError::Port),
            ("h.example:70000", InputError::Port),
            ("h\u{e9}.example", InputError::NonAscii),
            ("h.example\u{7}", InputError::Blank),
            (" h.example", InputError::Blank),
            ("", InputError::Blank),
            ("::1", InputError::Syntax),
            ("https://:443", InputError::Syntax),
        ];
        for (raw, want) in cases {
            assert_eq!(Endpoint::parse(raw), Err(want), "{raw:?}");
            for lang in [Lang::Ko, Lang::En] {
                let m = want.message(lang);
                assert!(!m.contains("MOCK_") && !m.contains("h.example"), "{m}");
            }
        }
    }

    fn plan(raws: &[&str]) -> Result<Plan, String> {
        let mut p = Plan::default();
        for r in raws {
            p.add(r, Lang::Ko).map_err(Cow::into_owned)?;
        }
        Ok(p)
    }

    fn keys(p: &Plan) -> Vec<String> {
        p.targets.iter().map(Endpoint::key).collect()
    }

    #[test]
    fn a_range_expands_to_its_hosts_with_its_source() {
        let p = plan(&["10.0.0.0/30"]).unwrap();
        assert_eq!(keys(&p), vec!["tls:10.0.0.1:443", "tls:10.0.0.2:443"]);
        let cidr = match p.targets[0].source {
            Source::Range(c) => c,
            other => panic!("{other:?}"),
        };
        assert_eq!(cidr.to_string(), "10.0.0.0/30");
        assert_eq!(p.targets[0].ip, Some(IpAddr::from([10, 0, 0, 1])));
        assert!(p.expanded());
        assert_eq!(plan(&["10.0.0.6/31"]).unwrap().targets.len(), 2);
        assert_eq!(plan(&["10.0.0.6/32"]).unwrap().targets.len(), 1);
        let ssh = plan(&["ssh://10.0.0.0/24:2222"]).unwrap();
        assert_eq!(ssh.targets.len(), 254);
        assert!(ssh
            .targets
            .iter()
            .all(|e| e.proto == Proto::Ssh && e.port == 2222));
        assert_eq!(
            plan(&["SSH://10.0.0.0/30"]).unwrap().targets[0].proto,
            Proto::Ssh
        );
        // 주소 하나만 적은 계획은 펼친 것이 아니다.
        assert!(!plan(&["www.example.com"]).unwrap().expanded());
    }

    #[test]
    fn range_refusals_do_not_repeat_the_range() {
        let cases = [
            ("10.0.0.5/24", InputError::RangeStart),
            ("8.8.8.0/24", InputError::RangeScope),
            ("100.64.0.0/30", InputError::RangeScope),
            ("169.254.0.0/30", InputError::RangeScope),
            ("224.0.0.0/24", InputError::RangeScope),
            ("0.0.0.0/8", InputError::RangeScope),
            ("fe80::/64", InputError::RangeScope),
            ("ssh://[fe80::]/64", InputError::RangeScope),
            ("10.0.0.0/30:9100", InputError::RangePrinter),
            ("ssh://10.0.0.0/30:9107", InputError::RangePrinter),
            ("10.0.0.0/33", InputError::Syntax),
            // https:// 의 '/' 는 지금처럼 경로다.
            ("https://10.0.0.0/24", InputError::Path),
            ("ssh://MOCK_USER@10.0.0.0/24", InputError::Credentials),
        ];
        for (raw, want) in cases {
            let got = plan(&[raw]).unwrap_err();
            assert_eq!(got, want.message(Lang::Ko), "{raw}");
            for lang in [Lang::Ko, Lang::En] {
                let m = want.message(lang);
                assert!(
                    !m.contains("10.0.0.0/30") && !m.contains("MOCK_") && !m.contains("8.8.8"),
                    "{m}"
                );
            }
        }
        // 프린터 포트는 대역에만 — 주소 하나는 지금처럼 받는다.
        assert!(plan(&["10.0.0.1:9100"]).is_ok());
        // 주소 하나의 처리(멀티캐스트 · 0.0.0.0)는 지금 그대로다.
        assert!(plan(&["224.0.0.1", "0.0.0.0", "8.8.8.8"]).is_ok());
        // 끝 '/' 하나는 지금처럼 주소 하나다 — 대역이 아니다.
        let p = plan(&["10.0.0.1/", "ssh://[::1]/", "https://10.0.0.2/"]).unwrap();
        assert_eq!(p.targets.len(), 3);
        assert!(!p.expanded() && p.targets.iter().all(|e| e.source == Source::Typed));
    }

    /// 큰 대역은 펼치지 않고 곧바로 거절한다 — 펼치기 전에 셌다.
    #[test]
    fn an_oversized_range_is_refused_without_expanding() {
        let started = std::time::Instant::now();
        let e = plan(&["10.0.0.0/8"]).unwrap_err();
        assert_eq!(e, too_many(Lang::Ko));
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        // 누계 — 510 + 3 = 513 은 셋째 주소에서 거절한다.
        let mut p = Plan::default();
        p.add("10.0.0.0/23", Lang::Ko).unwrap();
        p.add("172.16.0.1", Lang::Ko).unwrap();
        p.add("172.16.0.2", Lang::Ko).unwrap();
        assert_eq!(p.targets.len(), 512);
        assert_eq!(
            p.add("172.16.0.3", Lang::Ko).unwrap_err(),
            too_many(Lang::Ko)
        );
        assert_eq!(p.targets.len(), 512, "거절한 줄이 더해졌다");
    }

    /// 같은 주소 · 포트를 적은 쪽과 대역 둘 다에 두면 차례와 상관없이 적은 쪽 출처가 이긴다.
    #[test]
    fn a_typed_address_wins_over_the_same_range_address() {
        for order in [["10.0.0.0/30", "10.0.0.2"], ["10.0.0.2", "10.0.0.0/30"]] {
            let p = plan(&order).unwrap();
            assert_eq!(p.targets.len(), 2, "{order:?}");
            let two = p.targets.iter().find(|e| e.host == "10.0.0.2").unwrap();
            assert_eq!(two.source, Source::Typed, "{order:?}");
            let one = p.targets.iter().find(|e| e.host == "10.0.0.1").unwrap();
            assert!(one.source.is_range());
        }
        // 다른 규약은 다른 대상이다.
        assert_eq!(
            plan(&["10.0.0.0/30", "ssh://10.0.0.2"])
                .unwrap()
                .targets
                .len(),
            3
        );
    }

    #[test]
    fn the_summary_lists_each_range_and_the_total() {
        let p = plan(&["10.0.0.0/30", "ssh://10.0.0.0/30", "www.example.com"]).unwrap();
        let s = p.summary(Lang::Ko);
        assert!(
            s.contains("대역 10.0.0.0/30 (TLS 443): 2개 · 10.0.0.1 ~ 10.0.0.2"),
            "{s}"
        );
        assert!(s.contains("대역 10.0.0.0/30 (SSH 22): 2개"), "{s}");
        assert!(s.contains("적은 주소: 1개"), "{s}");
        assert!(s.contains("합계: 대상 5개"), "{s}");
        assert!(s.contains("35분"), "{s}");
        let en = p.summary(Lang::En);
        assert!(en.contains("total: 5 targets"), "{en}");
    }

    fn ask(typed: &str) -> (Plan, String) {
        let mut out = Vec::new();
        let got = addresses(Lang::Ko, &mut typed.as_bytes(), &mut out);
        (got, String::from_utf8(out).unwrap())
    }

    #[test]
    fn the_kex_ask_takes_one_address_per_line_and_asks_again() {
        let (got, out) =
            ask("www.example.com\nhttp://bad.example\nssh://192.0.2.10\n\nignored.example\n");
        assert_eq!(
            keys(&got),
            vec!["tls:www.example.com:443", "ssh:192.0.2.10:22"]
        );
        assert_eq!(out.matches("주소 2: ").count(), 2, "{out}");
        assert!(out.contains("https://, ssh://"), "{out}");
        assert!(out.contains("사설 대역"), "{out}");
        let many: String = (0..600).map(|i| format!("h{i}.example\n")).collect();
        let (got, out) = ask(&many);
        assert_eq!(got.targets.len(), 512);
        assert!(out.contains("512개를 다 받았습니다"), "{out}");
    }

    /// 묻는 줄의 대역도 누계한다 — 넘는 줄은 거절하고 같은 번호를 다시 묻는다.
    #[test]
    fn the_ask_counts_ranges_and_asks_the_same_number_again() {
        let (got, out) = ask("10.0.0.0/23\n10.0.2.0/30\nwww.example.com\nssh://10.0.0.0/30\n\n");
        assert_eq!(got.targets.len(), 512, "{out}");
        assert_eq!(out.matches(too_many(Lang::Ko)).count(), 2, "{out}");
        assert_eq!(out.matches("주소 3: ").count(), 3, "{out}");
        assert!(got.expanded());
    }
}
