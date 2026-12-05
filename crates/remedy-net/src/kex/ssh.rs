//! SSH 바이트 — 서버의 식별 줄과 첫 KEXINIT 을 판독하고, 기준 클라이언트가 고를 키 교환을 센다. 통신은 없다.
//!
//! OpenSSH 서버는 클라이언트의 식별 줄을 받으면 곧바로 자기 KEXINIT 을 보낸다(2026-12-05 실측). 우리는
//! KEXINIT 을 보내지 않고 닫는다 — 키 교환은 시작하지 않는다. 남이 보낸 바이트는 인쇄 가능한 ASCII · 이름당
//! 64자로 거르고, 규약과 어긋나면 [`Fault::Malformed`] 다.

use super::names::{OPENSSH_10_KEX, SSH_PQ};
use super::probe::Fault;

/// RFC 4253 4.2 — softwareversion 에 '-' 를 쓰지 않는다(그래서 `remedy_net`). CRLF 까지 255자 안.
pub(crate) const IDENT: &[u8] =
    concat!("SSH-2.0-remedy_net_", env!("CARGO_PKG_VERSION"), "\r\n").as_bytes();

/// OpenSSH 가 MaxStartups · PerSourcePenalties 로 받지 않을 때 보내는 줄(9.8 부터).
const NOT_ALLOWED: &[u8] = b"Not allowed at this time";
/// 같은 거절의 옛 줄 — OpenSSH 9.7 까지 MaxStartups 에 걸리면 이렇게 쓰고 닫는다.
const EXCEEDED_MAXSTARTUPS: &[u8] = b"Exceeded MaxStartups";
/// 줄 하나(LF 포함)의 상한.
const MAX_LINE: usize = 8192;
/// 식별 줄 앞의 줄 수 상한(RFC 4253 4.2 는 서버가 앞에 다른 줄을 보낼 수 있게 한다).
const MAX_PRE_LINES: usize = 1024;
/// packet_length 칸을 포함한 패킷 하나의 상한(RFC 4253 6.1).
const MAX_PACKET: usize = 35000;
/// KEXINIT 앞의 IGNORE(2) · DEBUG(4) 를 건너뛰는 상한.
const MAX_SKIP: usize = 3;
/// 이름 하나의 상한(RFC 4251 6).
const MAX_NAME: usize = 64;

/// 서버의 첫 답.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SshAnswer {
    /// KEXINIT 의 첫 목록(kex_algorithms) — 서버 차례 그대로.
    KexInit { kex: Vec<String> },
    /// 'Not allowed at this time' · 'Exceeded MaxStartups' — 지금은 연결을 받지 않는다.
    NotAllowed,
    /// KEXINIT 앞의 SSH_MSG_DISCONNECT.
    Disconnect,
    /// 식별 줄의 protoversion 이 2.0 · 1.99 가 아니다.
    NotSsh2,
}

/// 받은 바이트(처음부터)에서 첫 답. 모자라면 `Ok(None)`.
pub(crate) fn server_kexinit(buf: &[u8]) -> Result<Option<SshAnswer>, Fault> {
    match head(buf)? {
        Head::More => Ok(None),
        Head::NotAllowed => Ok(Some(SshAnswer::NotAllowed)),
        Head::Ident { ssh2: false, .. } => Ok(Some(SshAnswer::NotSsh2)),
        Head::Ident { ssh2: true, end } => packets(&buf[end..]),
    }
}

enum Head {
    More,
    NotAllowed,
    /// 식별 줄 — `end` 는 그 줄 다음 바이트의 자리다.
    Ident {
        ssh2: bool,
        end: usize,
    },
}

/// 식별 줄까지 — LF 까지가 한 줄이고 CR 은 있어도 없어도 된다.
fn head(buf: &[u8]) -> Result<Head, Fault> {
    let mut pos = 0;
    let mut lines = 0;
    loop {
        let rest = &buf[pos..];
        let Some(idx) = rest.iter().position(|&b| b == b'\n') else {
            return if rest.len() > MAX_LINE {
                Err(Fault::Malformed)
            } else {
                Ok(Head::More)
            };
        };
        if idx + 1 > MAX_LINE {
            return Err(Fault::Malformed);
        }
        let line = &rest[..idx];
        let text = line.strip_suffix(b"\r").unwrap_or(line);
        pos += idx + 1;
        if text.starts_with(b"SSH-") {
            return Ok(Head::Ident {
                ssh2: is_ssh2(text),
                end: pos,
            });
        }
        if text == NOT_ALLOWED || text == EXCEEDED_MAXSTARTUPS {
            return Ok(Head::NotAllowed);
        }
        lines += 1;
        if lines > MAX_PRE_LINES {
            return Err(Fault::Malformed);
        }
    }
}

/// `SSH-protoversion-softwareversion` 의 protoversion 이 2.0 또는 1.99(둘 다 받는 서버)인가.
fn is_ssh2(text: &[u8]) -> bool {
    let parts: Vec<&[u8]> = text.splitn(3, |&b| b == b'-').collect();
    parts.len() == 3 && (parts[1] == b"2.0" || parts[1] == b"1.99")
}

/// 식별 줄 다음의 binary packet — 암호화 전이라 평문이다.
fn packets(buf: &[u8]) -> Result<Option<SshAnswer>, Fault> {
    let mut pos = 0;
    let mut skipped = 0;
    loop {
        let rest = &buf[pos..];
        if rest.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        if len > MAX_PACKET - 4 || len + 4 < 16 || !(len + 4).is_multiple_of(8) {
            return Err(Fault::Malformed);
        }
        if rest.len() < len + 4 {
            return Ok(None);
        }
        pos += len + 4;
        let padding = usize::from(rest[4]);
        if padding < 4 || padding + 1 >= len {
            return Err(Fault::Malformed);
        }
        let payload = &rest[5..5 + len - padding - 1];
        match payload[0] {
            2 | 4 if skipped < MAX_SKIP => skipped += 1,
            1 => return Ok(Some(SshAnswer::Disconnect)),
            20 => return kexinit(payload).map(Some),
            _ => return Err(Fault::Malformed),
        }
    }
}

/// KEXINIT — 메시지 1 B · cookie 16 B 뒤에 name-list 열 개, 그 뒤에 boolean + u32.
fn kexinit(payload: &[u8]) -> Result<SshAnswer, Fault> {
    let mut p = 17;
    let mut kex: Vec<String> = Vec::new();
    for i in 0..10 {
        let (names, used) = name_list(payload, p)?;
        if i == 0 {
            kex = names;
        }
        p += used;
    }
    if payload.len().saturating_sub(p) < 5 || kex.is_empty() {
        return Err(Fault::Malformed);
    }
    Ok(SshAnswer::KexInit { kex })
}

/// `p` 자리의 name-list 하나와 그것이 차지한 바이트 수.
fn name_list(payload: &[u8], p: usize) -> Result<(Vec<String>, usize), Fault> {
    if payload.len().saturating_sub(p) < 4 {
        return Err(Fault::Malformed);
    }
    let len =
        u32::from_be_bytes([payload[p], payload[p + 1], payload[p + 2], payload[p + 3]]) as usize;
    if payload.len() - p - 4 < len {
        return Err(Fault::Malformed);
    }
    let raw = &payload[p + 4..p + 4 + len];
    if raw.iter().any(|&c| !(0x21..=0x7E).contains(&c)) {
        return Err(Fault::Malformed);
    }
    let names: Vec<String> = if raw.is_empty() {
        Vec::new()
    } else {
        raw.split(|&c| c == b',')
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .collect()
    };
    if names.iter().any(|n| n.is_empty() || n.len() > MAX_NAME) {
        return Err(Fault::Malformed);
    }
    Ok((names, 4 + len))
}

/// 기준 클라이언트와 서버가 맺을 키 교환.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SshChoice {
    /// 기준 클라이언트 차례로 서버 목록과 처음 겹치는 것(RFC 4253 7.1). 겹치는 것이 없으면 `None`.
    pub(crate) chosen: Option<&'static str>,
    /// 서버 목록 가운데 PQC 로 세는 이름 — 서버 차례 그대로, 중복 없이(그래서 [`SSH_PQ`] 의 수를 넘지 않는다).
    pub(crate) pq: Vec<String>,
}

/// `ext-info-s` · `kex-strict-s-v00@openssh.com` 같은 표지는 두 목록 어디에도 없어 저절로 빠진다.
pub(crate) fn choose(server: &[String]) -> SshChoice {
    let chosen = OPENSSH_10_KEX
        .iter()
        .find(|n| server.iter().any(|s| s == *n))
        .copied();
    // 서버가 같은 이름을 되풀이해도 지원 줄 · pq_names 가 부풀지 않게 한 번씩만 싣는다.
    let mut pq: Vec<String> = Vec::new();
    for s in server {
        if SSH_PQ.contains(&s.as_str()) && !pq.contains(s) {
            pq.push(s.clone());
        }
    }
    SshChoice { chosen, pq }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::kex::tests::sample;

    /// 패킷 하나 — 패딩은 4 B 이상이고 전체가 8 의 배수다.
    pub(crate) fn packet(payload: &[u8]) -> Vec<u8> {
        let mut padding = 8 - (5 + payload.len()) % 8;
        if padding < 4 {
            padding += 8;
        }
        let len = 1 + payload.len() + padding;
        let mut out = (len as u32).to_be_bytes().to_vec();
        out.push(padding as u8);
        out.extend_from_slice(payload);
        out.extend(std::iter::repeat_n(0u8, padding));
        out
    }

    /// KEXINIT payload — 첫 목록은 `kex`, 나머지 아홉은 `lists` 의 차례(모자라면 `none`).
    pub(crate) fn kexinit_payload(kex: &str, lists: &[&str]) -> Vec<u8> {
        let mut out = vec![20u8];
        out.extend_from_slice(&[0xAB; 16]);
        for i in 0..10 {
            let s = if i == 0 {
                kex
            } else {
                lists.get(i - 1).copied().unwrap_or("none")
            };
            out.extend_from_slice(&(s.len() as u32).to_be_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        out.extend_from_slice(&[0, 0, 0, 0, 0]);
        out
    }

    fn with_ident(rest: &[u8]) -> Vec<u8> {
        let mut out = b"SSH-2.0-OpenSSH_10.0\r\n".to_vec();
        out.extend_from_slice(rest);
        out
    }

    /// 한 번에, 그리고 7 B 씩 늘려 가며 넣는다.
    fn read(buf: &[u8]) -> Result<SshAnswer, Fault> {
        let whole = server_kexinit(buf);
        let mut cut = 7;
        let pieces = loop {
            match server_kexinit(&buf[..cut.min(buf.len())]) {
                Ok(None) if cut < buf.len() => cut += 7,
                other => break other,
            }
        };
        assert_eq!(whole, pieces, "잘라 넣은 결과가 다르다");
        whole.map(|a| a.expect("다 받았는데 답이 없다"))
    }

    fn kex_of(a: Result<SshAnswer, Fault>) -> Vec<String> {
        match a {
            Ok(SshAnswer::KexInit { kex }) => kex,
            other => panic!("KEXINIT 이 아니다: {other:?}"),
        }
    }

    #[test]
    fn the_identification_line_follows_rfc4253() {
        let text = std::str::from_utf8(IDENT).unwrap();
        assert!(text.starts_with("SSH-2.0-remedy_net_"), "{text}");
        assert!(text.ends_with("\r\n"));
        assert!(IDENT.len() <= 255);
        let software = text.trim_end().splitn(3, '-').nth(2).unwrap();
        assert!(!software.contains('-'), "softwareversion 에 '-' 가 있다");
        assert!(text.trim_end().bytes().all(|b| (0x21..=0x7E).contains(&b)));
    }

    #[test]
    fn openssh_10_kexinit_is_read() {
        let kex = kex_of(read(&sample("SSH_OPENSSH10_KEXINIT")));
        assert_eq!(kex[0], "mlkem768x25519-sha256");
        assert!(kex.iter().any(|n| n == "ext-info-s"), "{kex:?}");
        assert!(
            kex.iter().any(|n| n == "kex-strict-s-v00@openssh.com"),
            "{kex:?}"
        );
    }

    #[test]
    fn ssh_lines_before_the_identification_are_skipped() {
        let mut buf = b"hello\r\nbanner\nSSH-2.0-Test_1\n".to_vec();
        buf.extend(packet(&[2, 0, 0, 0, 0]));
        buf.extend(packet(&kexinit_payload("curve25519-sha256", &[])));
        assert_eq!(kex_of(read(&buf)), vec!["curve25519-sha256"]);
    }

    #[test]
    fn not_allowed_at_this_time_is_its_own_answer() {
        assert_eq!(read(&sample("SSH_NOT_ALLOWED")), Ok(SshAnswer::NotAllowed));
    }

    /// OpenSSH 9.7 까지의 MaxStartups 거절 — 9.8 부터의 'Not allowed at this time' 과 같은 답이다.
    #[test]
    fn exceeded_maxstartups_is_the_same_answer() {
        assert_eq!(read(b"Exceeded MaxStartups\r\n"), Ok(SshAnswer::NotAllowed));
        assert_eq!(read(b"Exceeded MaxStartups\n"), Ok(SshAnswer::NotAllowed));
        // 비슷하기만 한 줄은 식별 줄 앞의 줄로 센다.
        assert_eq!(server_kexinit(b"Exceeded MaxStartups now\r\n"), Ok(None));
    }

    /// 같은 PQC 이름을 1000번 되풀이한 KEXINIT — 이름은 한 번씩만 싣고 지원 줄이 부풀지 않는다.
    #[test]
    fn a_repeated_pq_name_is_kept_once() {
        let mut list = vec!["curve25519-sha256"];
        list.extend(std::iter::repeat_n("mlkem768nistp256-sha256", 1000));
        list.extend(["mlkem1024nistp384-sha384", "mlkem768nistp256-sha256"]);
        let buf = with_ident(&packet(&kexinit_payload(&list.join(","), &[])));
        let kex = kex_of(read(&buf));
        assert_eq!(kex.len(), 1003);
        let c = choose(&kex);
        assert_eq!(c.chosen, Some("curve25519-sha256"));
        assert_eq!(
            c.pq,
            vec!["mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"]
        );
        let j = crate::kex::judge::ssh(&Ok(SshAnswer::KexInit { kex }));
        assert_eq!(j.pq_names, c.pq);
        let line = j.support(remedy_sdk::i18n::Lang::Ko).unwrap();
        assert_eq!(line.matches("mlkem768nistp256-sha256").count(), 1, "{line}");
        assert!(line.len() < 300, "{}", line.len());
    }

    #[test]
    fn ssh_1_5_is_not_ssh2_but_1_99_is() {
        assert_eq!(read(b"SSH-1.5-old\r\n"), Ok(SshAnswer::NotSsh2));
        assert_eq!(read(b"SSH-2.0\r\n"), Ok(SshAnswer::NotSsh2));
        let mut buf = b"SSH-1.99-both\r\n".to_vec();
        buf.extend(packet(&kexinit_payload("curve25519-sha256", &[])));
        assert_eq!(kex_of(read(&buf)), vec!["curve25519-sha256"]);
    }

    #[test]
    fn bad_packets_are_malformed() {
        let kexinit = kexinit_payload("curve25519-sha256", &[]);
        // 패딩 3.
        let mut short_pad = packet(&kexinit);
        short_pad[4] = 3;
        assert_eq!(
            read(&with_ident(&short_pad)),
            Err(Fault::Malformed),
            "패딩 3"
        );
        // 전체가 8 의 배수가 아니다 — 끝에 한 바이트를 더하고 길이 칸도 하나 늘린다.
        let mut odd = packet(&kexinit);
        let len = u32::from_be_bytes([odd[0], odd[1], odd[2], odd[3]]) + 1;
        odd[..4].copy_from_slice(&len.to_be_bytes());
        odd.push(0);
        assert_eq!(
            read(&with_ident(&odd)),
            Err(Fault::Malformed),
            "8 의 배수 아님"
        );
        // 길이 40000.
        let big = with_ident(&40_000u32.to_be_bytes());
        assert_eq!(server_kexinit(&big), Err(Fault::Malformed), "길이 40000");
        // 첫 메시지 21.
        assert_eq!(
            read(&with_ident(&packet(&[21, 0, 0]))),
            Err(Fault::Malformed),
            "메시지 21"
        );
        // IGNORE 네 번.
        let mut ignores = Vec::new();
        for _ in 0..4 {
            ignores.extend(packet(&[2, 0, 0, 0, 0]));
        }
        ignores.extend(packet(&kexinit));
        assert_eq!(
            read(&with_ident(&ignores)),
            Err(Fault::Malformed),
            "IGNORE 넷"
        );
    }

    #[test]
    fn a_disconnect_before_kexinit_is_read() {
        let buf = with_ident(&packet(&[1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0]));
        assert_eq!(read(&buf), Ok(SshAnswer::Disconnect));
    }

    #[test]
    fn overlong_lines_and_too_many_lines_are_malformed() {
        let mut long = vec![b'x'; 9000];
        long.push(b'\n');
        assert_eq!(server_kexinit(&long), Err(Fault::Malformed), "9000 B 줄");
        assert_eq!(
            server_kexinit(&long[..8193]),
            Err(Fault::Malformed),
            "LF 없이 8193 B"
        );
        let many: Vec<u8> = b"banner\n".repeat(1025);
        assert_eq!(server_kexinit(&many), Err(Fault::Malformed), "앞 줄 1025개");
        let enough: Vec<u8> = b"banner\n".repeat(1024);
        assert_eq!(
            server_kexinit(&enough),
            Ok(None),
            "앞 줄 1024개는 더 기다린다"
        );
    }

    #[test]
    fn ssh_kexinit_names_are_checked() {
        let bad = |payload: Vec<u8>, what: &str| {
            assert_eq!(
                read(&with_ident(&packet(&payload))),
                Err(Fault::Malformed),
                "{what}"
            );
        };
        bad(kexinit_payload("curve25519-sha256,,x", &[]), "빈 이름");
        bad(kexinit_payload("curve25519-sha256\u{7f}", &[]), "0x7F");
        bad(kexinit_payload(&"a".repeat(65), &[]), "65자 이름");
        bad(kexinit_payload("", &[]), "빈 kex 목록");
        let mut cut = kexinit_payload("curve25519-sha256", &[]);
        cut.truncate(cut.len() - 9);
        bad(cut, "잘린 목록");
        let ok = kexinit_payload(&"a".repeat(64), &[]);
        assert!(
            read(&with_ident(&packet(&ok))).is_ok(),
            "64자 이름은 받는다"
        );
    }

    #[test]
    fn ssh_kexinit_first_name_list_is_split_and_unknown_names_ignored() {
        let names = |s: &str| s.split(',').map(str::to_string).collect::<Vec<_>>();
        let c = choose(&names("curve25519-sha256,mlkem768nistp256-sha256"));
        assert_eq!(c.chosen, Some("curve25519-sha256"));
        assert_eq!(c.pq, vec!["mlkem768nistp256-sha256"]);
        // 서버 차례가 아니라 기준 클라이언트 차례로 고른다.
        let c = choose(&names(
            "curve25519-sha256,sntrup761x25519-sha512@openssh.com,ext-info-s",
        ));
        assert_eq!(c.chosen, Some("sntrup761x25519-sha512@openssh.com"));
        let c = choose(&names("ext-info-s,kex-strict-s-v00@openssh.com"));
        assert_eq!(
            c,
            SshChoice {
                chosen: None,
                pq: Vec::new()
            }
        );
    }
}
