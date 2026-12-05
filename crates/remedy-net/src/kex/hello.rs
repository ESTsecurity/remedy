//! TLS 바이트 — ClientHello 를 짓고 서버의 첫 응답(ServerHello · HelloRetryRequest · 경보)을 판독한다. 통신은 없다.
//!
//! 기준 구현(2026-12-05 · 파이썬 탐침 · 실제 서버 8개 표본)과 바이트까지 같다. 판독기는 남이 보낸 바이트를
//! 읽으므로 길이를 모두 확인하고, 규약과 어긋나면 [`Fault::Malformed`] 로 멈춘다 — 서버가 보낸 글자를 옮기지 않는다.

use super::names::{server_share_len, MLKEM768_EK, X25519, X25519MLKEM768, X25519_SHARE};
use super::names::{SECP256R1, SECP384R1};
use super::probe::Fault;
use std::net::IpAddr;

const REC_CCS: u8 = 0x14;
const REC_ALERT: u8 = 0x15;
const REC_HS: u8 = 0x16;
const REC_APP: u8 = 0x17;
const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;

/// RFC 8446 4.1.3 — HelloRetryRequest 의 random.
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];
/// RFC 8446 4.1.3 — TLS 1.3 을 아는 서버가 1.2 · 1.1 로 답할 때 random 끝 8 B ('DOWNGRD' 01 · 00).
const DOWNGRADE_12: [u8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01];
const DOWNGRADE_11: [u8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00];

const CS13: [u16; 3] = [0x1301, 0x1302, 0x1303];
/// TLS 1.3 셋 · ECDHE+AEAD 여섯 · Chrome 의 꼬리 여섯(ECDHE CBC · RSA GCM · RSA CBC) — 꼬리가 없으면 ECDHE+AEAD
/// 가 없는 TLS 1.2 이하 서버가 겹치는 스위트 없이 경보로 답한다. TLS 1.3 의 선택은 [`CS13`] 으로 거른다.
const CS_COMMON: [u16; 15] = [
    0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C,
    0x009D, 0x002F, 0x0035,
];
const SIGALGS: [u16; 8] = [
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];

const EXT_SNI: u16 = 0x0000;
const EXT_GROUPS: u16 = 0x000A;
const EXT_ECPF: u16 = 0x000B;
const EXT_SIGALGS: u16 = 0x000D;
const EXT_EMS: u16 = 0x0017;
const EXT_VERSIONS: u16 = 0x002B;
const EXT_COOKIE: u16 = 0x002C;
const EXT_PSKMODES: u16 = 0x002D;
const EXT_KEYSHARE: u16 = 0x0033;
const EXT_RENEG: u16 = 0xFF01;

/// TLSPlaintext.length 의 상한(RFC 8446 5.1).
const MAX_RECORD: usize = 1 << 14;
/// ServerHello 몸의 상한 — 실제로는 1.2 KB 남짓이다.
const MAX_HELLO: usize = 8192;

/// 무엇을 제시하는 연결인가.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Offer {
    /// 연결 1 — 보통 클라이언트 꼴: TLS 1.3 · 1.2, 그룹 X25519MLKEM768 · X25519 · P-256 · P-384, 몫은 앞의 둘.
    Common,
    /// 연결 2 — TLS 1.3, X25519MLKEM768 하나.
    PqOnly,
}

impl Offer {
    fn suites(self) -> &'static [u16] {
        match self {
            Offer::Common => &CS_COMMON,
            Offer::PqOnly => &CS13,
        }
    }

    fn groups(self) -> &'static [u16] {
        match self {
            Offer::Common => &[X25519MLKEM768, X25519, SECP256R1, SECP384R1],
            Offer::PqOnly => &[X25519MLKEM768],
        }
    }

    /// 몫을 내는 그룹 — 서버의 ServerHello 는 이 가운데 하나여야 한다.
    fn shares(self) -> &'static [u16] {
        match self {
            Offer::Common => &[X25519MLKEM768, X25519],
            Offer::PqOnly => &[X25519MLKEM768],
        }
    }

    fn versions(self) -> &'static [u16] {
        match self {
            Offer::Common => &[0x0304, 0x0303],
            Offer::PqOnly => &[0x0304],
        }
    }

    fn tls12(self) -> bool {
        self == Offer::Common
    }
}

/// 서버의 첫 답.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    /// TLS 1.3 ServerHello — 고른 그룹과 몫 길이까지 맞았다.
    Hello13 {
        group: u16,
    },
    /// HelloRetryRequest — 고른 그룹(key_share) 또는 cookie 만.
    Retry {
        group: Option<u16>,
    },
    /// supported_versions 가 없는 ServerHello(TLS 1.2 이하).
    Hello12 {
        version: u16,
    },
    /// TLS 1.2 ServerHello 인데 random 끝에 하향 표시가 있다.
    Downgrade,
    Alert {
        level: u8,
        description: u8,
    },
}

/// ClientHello 레코드 하나. random · session_id 는 부르는 쪽이 연결마다 난수로 채운다.
pub(crate) fn client_hello(
    offer: Offer,
    sni: Option<&str>,
    random: &[u8; 32],
    session_id: &[u8; 32],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(1500);
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(random);
    body.push(32);
    body.extend_from_slice(session_id);
    put_u16_len(&mut body, &u16_list(offer.suites()));
    body.extend_from_slice(&[0x01, 0x00]);
    put_u16_len(&mut body, &extensions(offer, sni));
    let mut hs = vec![HS_CLIENT_HELLO];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut record = vec![REC_HS, 0x03, 0x01];
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

/// key_share 를 늘 맨 끝에 둔다 — 빈 확장으로 끝나면 깨지는 옛 서버가 있다. GREASE · padding · ALPN 은 넣지 않는다.
fn extensions(offer: Offer, sni: Option<&str>) -> Vec<u8> {
    let mut out = Vec::with_capacity(1400);
    if let Some(name) = sni {
        let mut entry = vec![0u8];
        put_u16_len(&mut entry, name.as_bytes());
        let mut list = Vec::new();
        put_u16_len(&mut list, &entry);
        ext(&mut out, EXT_SNI, &list);
    }
    if offer.tls12() {
        ext(&mut out, EXT_EMS, &[]);
        ext(&mut out, EXT_RENEG, &[0x00]);
    }
    ext(&mut out, EXT_GROUPS, &u16_len(&u16_list(offer.groups())));
    if offer.tls12() {
        ext(&mut out, EXT_ECPF, &[0x01, 0x00]);
    }
    ext(&mut out, EXT_SIGALGS, &u16_len(&u16_list(&SIGALGS)));
    ext(&mut out, EXT_PSKMODES, &[0x01, 0x01]);
    let versions = u16_list(offer.versions());
    let mut v = vec![versions.len() as u8];
    v.extend_from_slice(&versions);
    ext(&mut out, EXT_VERSIONS, &v);
    ext(&mut out, EXT_KEYSHARE, &u16_len(&key_shares(offer)));
    out
}

/// RFC 10024 4.1 — 하이브리드 몫은 ML-KEM 공개키(1184) 다음에 X25519(32). X25519 단독 몫은 같은 X25519 값이다.
fn key_shares(offer: Offer) -> Vec<u8> {
    let mut out = Vec::with_capacity(1260);
    for &group in offer.shares() {
        out.extend_from_slice(&group.to_be_bytes());
        let mut data = Vec::with_capacity(1216);
        if group == X25519MLKEM768 {
            data.extend_from_slice(&MLKEM768_EK);
        }
        data.extend_from_slice(&X25519_SHARE);
        put_u16_len(&mut out, &data);
    }
    out
}

fn ext(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    put_u16_len(out, data);
}

fn put_u16_len(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn u16_len(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 2);
    put_u16_len(&mut out, data);
    out
}

fn u16_list(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

/// SNI 로 보낼 이름 — IP 면 보내지 않고(RFC 6066 3), 끝의 '.' 는 뗀다.
pub(crate) fn sni_for(host: &str, ip: Option<IpAddr>) -> Option<&str> {
    if ip.is_some() {
        return None;
    }
    let name = host.trim_end_matches('.');
    (!name.is_empty()).then_some(name)
}

/// 받은 바이트(처음부터)에서 첫 답. 모자라면 `Ok(None)` — 부르는 쪽이 더 읽고 처음부터 다시 판다(32 KiB 안이다).
pub(crate) fn first_answer(
    buf: &[u8],
    offer: Offer,
    session_id: &[u8; 32],
) -> Result<Option<Answer>, Fault> {
    let mut hs: Vec<u8> = Vec::new();
    let mut pos = 0;
    let mut warned = false;
    while let Some((kind, fragment)) = next_record(buf, &mut pos)? {
        let answer = match kind {
            REC_HS => handshake(&mut hs, fragment, offer, session_id)?,
            REC_ALERT => alert(&hs, fragment, &mut warned)?,
            REC_CCS if hs.is_empty() && fragment == [0x01] => None,
            _ => return Err(Fault::Malformed),
        };
        if answer.is_some() {
            return Ok(answer);
        }
    }
    Ok(None)
}

/// 다음 레코드 하나 — 다 오지 않았으면 `None`.
fn next_record<'a>(buf: &'a [u8], pos: &mut usize) -> Result<Option<(u8, &'a [u8])>, Fault> {
    let rest = &buf[*pos..];
    if rest.len() < 5 {
        return Ok(None);
    }
    let kind = rest[0];
    if !matches!(kind, REC_CCS | REC_ALERT | REC_HS | REC_APP) {
        return Err(Fault::NotTls {
            ssh: buf.starts_with(b"SSH-"),
        });
    }
    let len = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
    if len > MAX_RECORD {
        return Err(Fault::Malformed);
    }
    if rest.len() - 5 < len {
        return Ok(None);
    }
    *pos += 5 + len;
    Ok(Some((kind, &rest[5..5 + len])))
}

/// 핸드셰이크 조각을 이어 붙이고, ServerHello 가 다 모이면 판다.
fn handshake(
    hs: &mut Vec<u8>,
    fragment: &[u8],
    offer: Offer,
    session_id: &[u8; 32],
) -> Result<Option<Answer>, Fault> {
    if fragment.is_empty() {
        return Err(Fault::Malformed);
    }
    hs.extend_from_slice(fragment);
    if hs.len() < 4 {
        return Ok(None);
    }
    if hs[0] != HS_SERVER_HELLO {
        return Err(Fault::Malformed);
    }
    let len = u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize;
    if len > MAX_HELLO {
        return Err(Fault::Malformed);
    }
    if hs.len() < 4 + len {
        return Ok(None);
    }
    server_hello(&hs[4..4 + len], offer, session_id).map(Some)
}

/// 경보 — TLS 1.2 서버의 SNI 경고(level 1 · 112)는 한 번만 건너뛴다.
fn alert(hs: &[u8], fragment: &[u8], warned: &mut bool) -> Result<Option<Answer>, Fault> {
    if !hs.is_empty() || fragment.len() != 2 {
        return Err(Fault::Malformed);
    }
    let (level, description) = (fragment[0], fragment[1]);
    if level == 1 && description == 112 && !*warned {
        *warned = true;
        return Ok(None);
    }
    Ok(Some(Answer::Alert { level, description }))
}

struct Hello<'a> {
    legacy: u16,
    random: &'a [u8],
    session_id: &'a [u8],
    suite: u16,
    compression: u8,
    extensions: Vec<(u16, &'a [u8])>,
}

impl Hello<'_> {
    fn find(&self, kind: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, d)| *d)
    }
}

fn server_hello(m: &[u8], offer: Offer, session_id: &[u8; 32]) -> Result<Answer, Fault> {
    let h = parse_hello(m)?;
    let retry = h.random == HRR_RANDOM;
    match h.find(EXT_VERSIONS) {
        Some(selected) => hello13(&h, selected, retry, offer, session_id),
        None => hello12(&h, retry, offer),
    }
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn parse_hello(m: &[u8]) -> Result<Hello<'_>, Fault> {
    if m.len() < 38 {
        return Err(Fault::Malformed);
    }
    let sid_len = usize::from(m[34]);
    if sid_len > 32 || m.len() < 35 + sid_len + 3 {
        return Err(Fault::Malformed);
    }
    let p = 35 + sid_len;
    let rest = p + 3;
    let extensions = if rest < m.len() {
        if m.len() - rest < 2 || usize::from(be16(&m[rest..])) != m.len() - rest - 2 {
            return Err(Fault::Malformed);
        }
        read_extensions(&m[rest + 2..])?
    } else {
        Vec::new()
    };
    Ok(Hello {
        legacy: be16(m),
        random: &m[2..34],
        session_id: &m[35..p],
        suite: be16(&m[p..]),
        compression: m[p + 2],
        extensions,
    })
}

/// 확장 목록 — 같은 확장이 두 번 오면 규약 위반이다.
fn read_extensions(data: &[u8]) -> Result<Vec<(u16, &[u8])>, Fault> {
    let mut out: Vec<(u16, &[u8])> = Vec::new();
    let mut p = 0;
    while p < data.len() {
        if data.len() - p < 4 {
            return Err(Fault::Malformed);
        }
        let kind = be16(&data[p..]);
        let len = usize::from(be16(&data[p + 2..]));
        if data.len() - p - 4 < len || out.iter().any(|(k, _)| *k == kind) {
            return Err(Fault::Malformed);
        }
        out.push((kind, &data[p + 4..p + 4 + len]));
        p += 4 + len;
    }
    Ok(out)
}

/// supported_versions 가 있는 답 — TLS 1.3 ServerHello 또는 HelloRetryRequest.
fn hello13(
    h: &Hello,
    selected: &[u8],
    retry: bool,
    offer: Offer,
    session_id: &[u8; 32],
) -> Result<Answer, Fault> {
    let valid = selected == [0x03, 0x04]
        && h.legacy == 0x0303
        && h.session_id == session_id
        && CS13.contains(&h.suite)
        && offer.suites().contains(&h.suite)
        && h.compression == 0;
    let allowed: &[u16] = if retry {
        &[EXT_VERSIONS, EXT_KEYSHARE, EXT_COOKIE]
    } else {
        &[EXT_VERSIONS, EXT_KEYSHARE]
    };
    if !valid || h.extensions.iter().any(|(k, _)| !allowed.contains(k)) {
        return Err(Fault::Malformed);
    }
    let key_share = h.find(EXT_KEYSHARE);
    if retry {
        return match key_share {
            // RFC 8446 4.1.4 — ClientHello 를 바꾸게 하지 않는 HRR 은 규약 위반이다.
            None if h.find(EXT_COOKIE).is_none() => Err(Fault::Malformed),
            None => Ok(Answer::Retry { group: None }),
            Some(g) if g.len() == 2 => Ok(Answer::Retry {
                group: Some(be16(g)),
            }),
            Some(_) => Err(Fault::Malformed),
        };
    }
    server_share(key_share.ok_or(Fault::Malformed)?, offer)
}

/// ServerHello 의 key_share — 몫을 낸 그룹이고 길이가 그 그룹의 것이어야 한다.
fn server_share(ks: &[u8], offer: Offer) -> Result<Answer, Fault> {
    if ks.len() < 4 {
        return Err(Fault::Malformed);
    }
    let group = be16(ks);
    let len = usize::from(be16(&ks[2..]));
    if len != ks.len() - 4
        || !offer.shares().contains(&group)
        || server_share_len(group) != Some(len)
    {
        return Err(Fault::Malformed);
    }
    Ok(Answer::Hello13 { group })
}

/// supported_versions 가 없는 답 — TLS 1.2 이하.
fn hello12(h: &Hello, retry: bool, offer: Offer) -> Result<Answer, Fault> {
    if retry || !(0x0300..=0x0303).contains(&h.legacy) {
        return Err(Fault::Malformed);
    }
    if h.random[24..] == DOWNGRADE_12 || h.random[24..] == DOWNGRADE_11 {
        return Ok(Answer::Downgrade);
    }
    if CS13.contains(&h.suite) || !offer.suites().contains(&h.suite) {
        return Err(Fault::Malformed);
    }
    Ok(Answer::Hello12 { version: h.legacy })
}

/// 경보 번호의 IANA 이름(언어 무관). 모르면 `unknown`.
pub(crate) fn alert_name(description: u8) -> &'static str {
    match description {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        22 => "record_overflow",
        40 => "handshake_failure",
        42 => "bad_certificate",
        43 => "unsupported_certificate",
        44 => "certificate_revoked",
        45 => "certificate_expired",
        46 => "certificate_unknown",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        49 => "access_denied",
        50 => "decode_error",
        51 => "decrypt_error",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        86 => "inappropriate_fallback",
        90 => "user_canceled",
        109 => "missing_extension",
        110 => "unsupported_extension",
        112 => "unrecognized_name",
        116 => "certificate_required",
        117 => "general_error",
        120 => "no_application_protocol",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kex::tests::sample;
    use sha2::{Digest, Sha256};

    const FIXED_RANDOM: [u8; 32] = fill(0);
    const FIXED_SID: [u8; 32] = fill(32);

    const fn fill(start: u8) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut i = 0;
        while i < 32 {
            out[i] = start + i as u8;
            i += 1;
        }
        out
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// 한 번에, 그리고 7 B 씩 늘려 가며 넣는다 — 모자라면 `None` 을 내고, 다 받으면 같은 답을 낸다.
    fn read(buf: &[u8], offer: Offer) -> Result<Answer, Fault> {
        let whole = first_answer(buf, offer, &FIXED_SID);
        let mut cut = 7;
        let pieces = loop {
            match first_answer(&buf[..cut.min(buf.len())], offer, &FIXED_SID) {
                Ok(None) if cut < buf.len() => cut += 7,
                other => break other,
            }
        };
        assert_eq!(whole, pieces, "잘라 넣은 결과가 다르다");
        whole.map(|a| a.expect("다 받았는데 답이 없다"))
    }

    /// 레코드 머리를 다시 단 ServerHello 메시지 — 시험이 몸을 바꿀 때 쓴다.
    fn sh_body(sample_name: &str) -> Vec<u8> {
        let s = sample(sample_name);
        let len = u32::from_be_bytes([0, s[6], s[7], s[8]]) as usize;
        s[9..9 + len].to_vec()
    }

    fn records(body: &[u8]) -> Vec<u8> {
        let mut hs = vec![HS_SERVER_HELLO];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(body);
        record(REC_HS, &hs)
    }

    fn record(kind: u8, data: &[u8]) -> Vec<u8> {
        let mut r = vec![kind, 0x03, 0x03];
        r.extend_from_slice(&(data.len() as u16).to_be_bytes());
        r.extend_from_slice(data);
        r
    }

    #[test]
    fn client_hello_matches_the_reference_bytes() {
        let cases = [
            (
                Offer::Common,
                None,
                1440,
                "46486a99453b7129adda00619f03dd3e999373fae568d87cd24b10cb32bcca07",
            ),
            (
                Offer::PqOnly,
                None,
                1357,
                "ec2d45b127c149955072f683958d9d17ed4e4d4f9d83f2f13dbbfa5301879df1",
            ),
            (
                Offer::Common,
                Some("example.com"),
                1460,
                "b0cd6f2912e90a844b3cf3d15e50968ac2d89314f1a66ad0648bc9b23564e530",
            ),
            (
                Offer::PqOnly,
                Some("example.com"),
                1377,
                "ada7126f0739af395da42214980739e677ed5c633424544d549316a4fa4c1625",
            ),
        ];
        for (offer, sni, len, digest) in cases {
            let ch = client_hello(offer, sni, &FIXED_RANDOM, &FIXED_SID);
            assert_eq!(ch.len(), len, "{offer:?} {sni:?} 길이");
            assert_eq!(
                hex(&Sha256::digest(&ch)),
                digest,
                "{offer:?} {sni:?} 바이트"
            );
        }
    }

    /// 하이브리드 몫은 ML-KEM 공개키로 시작해 X25519 로 끝난다.
    #[test]
    fn key_share_puts_mlkem_before_x25519() {
        let ks = key_shares(Offer::PqOnly);
        assert_eq!(be16(&ks), X25519MLKEM768);
        assert_eq!(usize::from(be16(&ks[2..])), 1216);
        assert_eq!(&ks[4..4 + 1184], &MLKEM768_EK[..]);
        assert_eq!(&ks[4 + 1184..], &X25519_SHARE[..]);
    }

    #[test]
    fn sni_is_left_out_for_an_ip_and_the_trailing_dot_is_dropped() {
        assert_eq!(sni_for("www.example.com.", None), Some("www.example.com"));
        assert_eq!(sni_for("192.0.2.1", "192.0.2.1".parse().ok()), None);
        assert_eq!(sni_for(".", None), None);
    }

    #[test]
    fn a_hybrid_server_hello_is_read() {
        let a = read(&sample("TLS_SH13_X25519MLKEM768"), Offer::Common);
        assert_eq!(
            a,
            Ok(Answer::Hello13 {
                group: X25519MLKEM768
            })
        );
    }

    /// 연결 1 은 TLS 1.2 전용 스위트도 제시한다 — TLS 1.3 이라 말하면서 그런 스위트를 고른 답은 받지 않는다(CS13 검사).
    #[test]
    fn a_tls13_hello_with_a_tls12_suite_is_malformed() {
        for suite in [0xC02Bu16, 0xC013, 0x002F] {
            let mut body = sh_body("TLS_SH13_X25519MLKEM768");
            let at = 35 + usize::from(body[34]);
            body[at..at + 2].copy_from_slice(&suite.to_be_bytes());
            assert_eq!(
                read(&records(&body), Offer::Common),
                Err(Fault::Malformed),
                "{suite:#06x}"
            );
        }
    }

    #[test]
    fn the_pq_only_server_hello_is_read() {
        let a = read(&sample("TLS_SH13_PQ_CONN2"), Offer::PqOnly);
        assert_eq!(
            a,
            Ok(Answer::Hello13 {
                group: X25519MLKEM768
            })
        );
    }

    #[test]
    fn a_server_hello_split_over_three_records_is_reassembled() {
        let body = sh_body("TLS_SH13_X25519MLKEM768");
        let mut hs = vec![HS_SERVER_HELLO];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        let mut buf = record(REC_HS, &hs[..3]);
        buf.extend(record(REC_HS, &hs[3..600]));
        buf.extend(record(REC_HS, &hs[600..]));
        assert_eq!(
            read(&buf, Offer::Common),
            Ok(Answer::Hello13 {
                group: X25519MLKEM768
            })
        );
    }

    #[test]
    fn an_alert_between_handshake_fragments_is_malformed() {
        let full = records(&sh_body("TLS_SH13_X25519MLKEM768"));
        let mut buf = record(REC_HS, &full[5..105]);
        buf.extend(record(REC_ALERT, &[2, 40]));
        assert_eq!(read(&buf, Offer::Common), Err(Fault::Malformed));
    }

    #[test]
    fn one_change_cipher_spec_before_the_hello_is_skipped() {
        let mut buf = record(REC_CCS, &[0x01]);
        buf.extend(sample("TLS_SH13_X25519MLKEM768"));
        assert_eq!(
            read(&buf, Offer::Common),
            Ok(Answer::Hello13 {
                group: X25519MLKEM768
            })
        );
    }

    #[test]
    fn a_change_cipher_spec_other_than_01_is_malformed() {
        let mut buf = record(REC_CCS, &[0x02]);
        buf.extend(sample("TLS_SH13_X25519MLKEM768"));
        assert_eq!(read(&buf, Offer::Common), Err(Fault::Malformed));
    }

    #[test]
    fn a_zero_length_handshake_record_is_malformed() {
        assert_eq!(
            read(&record(REC_HS, &[]), Offer::Common),
            Err(Fault::Malformed)
        );
    }

    #[test]
    fn a_record_over_2_14_is_malformed() {
        let buf = [REC_HS, 0x03, 0x03, 0x40, 0x01];
        assert_eq!(
            first_answer(&buf, Offer::Common, &FIXED_SID),
            Err(Fault::Malformed)
        );
    }

    #[test]
    fn application_data_first_is_malformed() {
        assert_eq!(
            read(&record(REC_APP, &[0; 20]), Offer::Common),
            Err(Fault::Malformed)
        );
    }

    #[test]
    fn an_http_answer_is_not_tls() {
        let a = read(b"HTTP/1.1 400 Bad Request\r\n\r\n", Offer::Common);
        assert_eq!(a, Err(Fault::NotTls { ssh: false }));
    }

    #[test]
    fn an_ssh_banner_is_not_tls_and_says_so() {
        let a = read(&sample("SSH_OPENSSH10_KEXINIT"), Offer::Common);
        assert_eq!(a, Err(Fault::NotTls { ssh: true }));
    }

    #[test]
    fn fatal_alerts_40_and_70_are_read() {
        let a = read(&sample("TLS_ALERT_40"), Offer::PqOnly);
        assert_eq!(
            a,
            Ok(Answer::Alert {
                level: 2,
                description: 40
            })
        );
        let a = read(&sample("TLS_ALERT_70"), Offer::PqOnly);
        assert_eq!(
            a,
            Ok(Answer::Alert {
                level: 2,
                description: 70
            })
        );
    }

    #[test]
    fn an_alert_record_of_three_bytes_is_malformed() {
        assert_eq!(
            read(&record(REC_ALERT, &[2, 40, 0]), Offer::Common),
            Err(Fault::Malformed)
        );
    }

    #[test]
    fn a_tls12_server_hello_is_read() {
        let a = read(&sample("TLS_SH12"), Offer::Common);
        assert_eq!(a, Ok(Answer::Hello12 { version: 0x0303 }));
    }

    /// ECDHE+AEAD 가 없는 서버 — Chrome 의 꼬리(TLS_RSA_WITH_AES_128_CBC_SHA)를 고른 TLS 1.0 답도 읽는다.
    #[test]
    fn a_tls10_hello_with_a_suite_from_the_chrome_tail_is_read() {
        let mut body = sh_body("TLS_SH12");
        body[..2].copy_from_slice(&[0x03, 0x01]);
        let at = 35 + usize::from(body[34]);
        body[at..at + 2].copy_from_slice(&0x002Fu16.to_be_bytes());
        assert_eq!(
            read(&records(&body), Offer::Common),
            Ok(Answer::Hello12 { version: 0x0301 })
        );
        // 연결 2 는 TLS 1.3 셋만 제시했다.
        assert_eq!(read(&records(&body), Offer::PqOnly), Err(Fault::Malformed));
    }

    #[test]
    fn one_warning_112_is_skipped_but_not_two() {
        let warning = record(REC_ALERT, &[1, 112]);
        let mut once = warning.clone();
        once.extend(sample("TLS_SH12"));
        assert_eq!(
            read(&once, Offer::Common),
            Ok(Answer::Hello12 { version: 0x0303 })
        );
        let mut twice = warning.clone();
        twice.extend(warning);
        twice.extend(sample("TLS_SH12"));
        assert_eq!(
            read(&twice, Offer::Common),
            Ok(Answer::Alert {
                level: 1,
                description: 112
            })
        );
    }

    #[test]
    fn nothing_yet_needs_more_bytes() {
        assert_eq!(first_answer(&[], Offer::Common, &FIXED_SID), Ok(None));
        let sh = sample("TLS_SH13_X25519MLKEM768");
        assert_eq!(
            first_answer(&sh[..300], Offer::Common, &FIXED_SID),
            Ok(None)
        );
    }

    #[test]
    fn a_classic_retry_is_read() {
        let a = read(&sample("TLS_HRR_P256"), Offer::Common);
        assert_eq!(
            a,
            Ok(Answer::Retry {
                group: Some(SECP256R1)
            })
        );
    }

    /// 확장 `exts` 를 단 HRR 몸.
    fn retry_body(exts: &[u8]) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&HRR_RANDOM);
        body.push(32);
        body.extend_from_slice(&FIXED_SID);
        body.extend_from_slice(&[0x13, 0x01, 0x00]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(exts);
        body
    }

    /// key_share 를 빼고 cookie 를 넣은 HRR — 그룹 없이 다시 요청한다.
    #[test]
    fn a_cookie_only_retry_has_no_group() {
        let body = retry_body(&[
            0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x2c, 0x00, 0x04, 0x00, 0x02, 0xab, 0xcd,
        ]);
        assert_eq!(
            read(&records(&body), Offer::Common),
            Ok(Answer::Retry { group: None })
        );
    }

    /// key_share 도 cookie 도 없는 HRR — 바꿀 것을 말하지 않는 다시 요청은 규약 위반이다(RFC 8446 4.1.4).
    #[test]
    fn a_retry_with_neither_share_nor_cookie_is_malformed() {
        let body = retry_body(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        assert_eq!(read(&records(&body), Offer::Common), Err(Fault::Malformed));
    }

    #[test]
    fn a_session_id_echo_mismatch_is_malformed() {
        let mut body = sh_body("TLS_SH13_X25519MLKEM768");
        body[35..67].fill(0);
        assert_eq!(read(&records(&body), Offer::Common), Err(Fault::Malformed));
    }

    /// 몫 자리 — 몸의 끝 1124 B 가 `group(2) len(2) data(1120)` 이다.
    fn share_at(body: &[u8]) -> usize {
        body.len() - 1124
    }

    #[test]
    fn a_share_for_an_unoffered_group_is_malformed() {
        let mut body = sh_body("TLS_SH13_X25519MLKEM768");
        let at = share_at(&body);
        assert_eq!(be16(&body[at..]), X25519MLKEM768);
        body[at..at + 2].copy_from_slice(&0x11EBu16.to_be_bytes());
        assert_eq!(read(&records(&body), Offer::Common), Err(Fault::Malformed));
    }

    #[test]
    fn a_share_of_the_wrong_length_is_malformed() {
        let mut body = sh_body("TLS_SH13_X25519MLKEM768");
        let at = share_at(&body);
        body.pop();
        let n = body.len();
        // 확장 묶음 · key_share 확장 · 몫의 길이를 한 바이트씩 줄여 앞뒤를 맞춘다 — 몫 길이만 1119 로 틀린다.
        let ext_total = usize::from(be16(&body[67 + 3..]));
        body[70..72].copy_from_slice(&((ext_total - 1) as u16).to_be_bytes());
        body[at - 2..at].copy_from_slice(&1123u16.to_be_bytes());
        body[at + 2..at + 4].copy_from_slice(&1119u16.to_be_bytes());
        assert_eq!(n, at + 1123);
        assert_eq!(read(&records(&body), Offer::Common), Err(Fault::Malformed));
    }

    #[test]
    fn a_tls12_hello_with_the_downgrade_mark_is_read() {
        let mut body = sh_body("TLS_SH12");
        body[2 + 24..2 + 32].copy_from_slice(&DOWNGRADE_12);
        assert_eq!(read(&records(&body), Offer::Common), Ok(Answer::Downgrade));
    }
}
