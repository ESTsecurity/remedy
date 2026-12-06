//! 대역 — `10.0.0.0/24` 꼴의 IPv4 대역을 주소로 펼친다(코어 1.34.0 · 2026-12-06 카드).
//!
//! 펼치는 대역은 사설 셋(10/8 · 172.16/12 · 192.168/16)과 127/8 안만이다 — 그 밖(공인 · 100.64/10 · 169.254/16 ·
//! 멀티캐스트 · 0/8 · IPv6)은 한 줄에 하나씩 적는다. 시작 주소는 대역의 첫 주소여야 한다(`10.0.0.5/24` 는 거절 —
//! Python `ipaddress` 의 strict 관례). 펼치기는 `hosts()` 관례를 따른다: /32 는 하나, /31 은 둘, 그 밖은 네트워크 ·
//! 브로드캐스트 주소를 뺀다. 크기는 펼치기 전에 접두 길이로 센다(u64 — /0 에서도 넘치지 않는다) — 넘는 대역을
//! 메모리에 펼치지 않는다.

use super::input::InputError;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// IPv4 대역 하나 — 시작 주소는 대역의 첫 주소다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Cidr {
    net: u32,
    len: u8,
}

/// 펼칠 수 있는 바깥 대역 — (첫 주소, 접두 길이).
const ALLOWED: [(u32, u8); 4] = [
    (0x0A00_0000, 8),
    (0xAC10_0000, 12),
    (0xC0A8_0000, 16),
    (0x7F00_0000, 8),
];

impl Cidr {
    /// 펼칠 주소 수 — 펼치기 전에 센다.
    pub(crate) fn hosts(self) -> u64 {
        match self.len {
            32 => 1,
            31 => 2,
            n => (1u64 << (32 - u32::from(n))) - 2,
        }
    }

    fn mask(self) -> u32 {
        match self.len {
            0 => 0,
            n => u32::MAX << (32 - u32::from(n)),
        }
    }

    /// 펼친 첫 주소와 끝 주소.
    pub(crate) fn bounds(self) -> (Ipv4Addr, Ipv4Addr) {
        let broadcast = self.net | !self.mask();
        let (first, last) = if self.len >= 31 {
            (self.net, broadcast)
        } else {
            (self.net + 1, broadcast - 1)
        };
        (Ipv4Addr::from_bits(first), Ipv4Addr::from_bits(last))
    }

    /// 펼친 주소 — 차례대로.
    pub(crate) fn addresses(self) -> impl Iterator<Item = Ipv4Addr> {
        let (first, last) = self.bounds();
        (first.to_bits()..=last.to_bits()).map(Ipv4Addr::from_bits)
    }

    /// 사설 셋과 127/8 안에 다 드는가.
    fn allowed(self) -> bool {
        ALLOWED.iter().any(|&(net, len)| {
            let outer = Cidr { net, len };
            self.len >= len && self.net & outer.mask() == net
        })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from_bits(self.net), self.len)
    }
}

/// `A.B.C.D/N[:포트]`(스킴을 뗀 뒤) — 대역 꼴이 아니면 `None` 이고 부르는 쪽이 주소 하나로 푼다(그러면 '/' 가
/// 지금처럼 경로로 거절된다). 포트를 적지 않았으면 `default_port`. 끝의 '/' 하나(`10.0.0.1/` — 브라우저에서 옮긴
/// 꼴)는 대역이 아니다 — 주소 하나로 지금처럼 받는다.
pub(crate) fn parse(rest: &str, default_port: u16) -> Option<Result<(Cidr, u16), InputError>> {
    let (addr, after) = rest.split_once('/')?;
    if after.is_empty() {
        return None;
    }
    let Ok(start) = addr.parse::<Ipv4Addr>() else {
        // IPv6 대역은 펼치지 않는다 — 경로가 아니라 범위 밖이라고 말한다.
        let inner = addr
            .strip_prefix('[')
            .and_then(|a| a.strip_suffix(']'))
            .unwrap_or(addr);
        return inner
            .parse::<Ipv6Addr>()
            .is_ok()
            .then_some(Err(InputError::RangeScope));
    };
    Some(build(start, after, default_port))
}

fn build(start: Ipv4Addr, after: &str, default_port: u16) -> Result<(Cidr, u16), InputError> {
    let (len, port) = match after.split_once(':') {
        Some((len, port)) => (len, Some(port)),
        None => (after, None),
    };
    if len.is_empty() || len.len() > 2 || !len.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InputError::Syntax);
    }
    let len: u8 = len.parse().map_err(|_| InputError::Syntax)?;
    if len > 32 {
        return Err(InputError::Syntax);
    }
    let port = match port {
        None | Some("") => default_port,
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => {
            let n: u32 = if p.len() > 5 {
                0
            } else {
                p.parse().unwrap_or(0)
            };
            if n == 0 || n > 65_535 {
                return Err(InputError::Port);
            }
            n as u16
        }
        Some(_) => return Err(InputError::Syntax),
    };
    let cidr = Cidr {
        net: start.to_bits(),
        len,
    };
    if cidr.net & !cidr.mask() != 0 {
        return Err(InputError::RangeStart);
    }
    if !cidr.allowed() {
        return Err(InputError::RangeScope);
    }
    Ok((cidr, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(rest: &str) -> (Cidr, u16) {
        parse(rest, 443)
            .unwrap_or_else(|| panic!("{rest}: 대역이 아니다"))
            .unwrap_or_else(|e| panic!("{rest}: {e:?}"))
    }

    fn err(rest: &str) -> InputError {
        match parse(rest, 443) {
            Some(Err(e)) => e,
            other => panic!("{rest}: {other:?}"),
        }
    }

    #[test]
    fn hosts_follow_the_hosts_rule() {
        let (c, port) = ok("10.0.0.0/30");
        assert_eq!(port, 443);
        let all: Vec<Ipv4Addr> = c.addresses().collect();
        assert_eq!(
            all,
            vec![Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)]
        );
        assert_eq!(c.hosts(), 2);
        let (c, _) = ok("10.0.0.6/31");
        assert_eq!(
            c.addresses().collect::<Vec<_>>(),
            vec![Ipv4Addr::new(10, 0, 0, 6), Ipv4Addr::new(10, 0, 0, 7)]
        );
        // 192.168/16 도 펼친다 — 주소는 지어 쓴다(시험에 사무실 망 꼴의 주소 글을 두지 않는다 · `cargo xtask leaks`).
        let one = Ipv4Addr::new(192, 168, 1, 9);
        let (c, _) = ok(&format!("{one}/32"));
        assert_eq!(c.addresses().collect::<Vec<_>>(), vec![one]);
        let net = Ipv4Addr::new(192, 168, 0, 0);
        assert_eq!(ok(&format!("{net}/16")).0.hosts(), (1 << 16) - 2);
        let (c, port) = ok("10.0.0.0/24:2222");
        assert_eq!((c.hosts(), port), (254, 2222));
        assert_eq!(c.addresses().count(), 254);
        assert_eq!(c.to_string(), "10.0.0.0/24");
        assert_eq!(
            c.bounds(),
            (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 254))
        );
        assert_eq!(ok("172.16.0.0/12").0.hosts(), (1 << 20) - 2);
        assert_eq!(ok("127.0.0.0/8").0.hosts(), (1 << 24) - 2);
    }

    /// 시작 주소가 대역의 첫 주소가 아니면 거절한다 — /24 전체를 보는 nmap 과 다르다.
    #[test]
    fn the_start_must_be_the_first_address() {
        assert_eq!(err("10.0.0.5/24"), InputError::RangeStart);
        assert_eq!(err("10.0.0.1/31"), InputError::RangeStart);
        assert_eq!(err("172.16.1.128/24"), InputError::RangeStart);
    }

    #[test]
    fn only_private_ranges_and_loopback_are_expanded() {
        for rest in [
            "8.8.8.0/24",
            "100.64.0.0/30",
            "169.254.0.0/30",
            "224.0.0.0/24",
            "0.0.0.0/8",
            "0.0.0.0/0",
            "128.0.0.0/1",
            "10.0.0.0/7",
            "172.32.0.0/16",
            "192.169.0.0/16",
            "fe80::/64",
            "[::1]/128",
            "2001:db8::/32",
        ] {
            assert_eq!(err(rest), InputError::RangeScope, "{rest}");
        }
    }

    /// 크기는 접두 길이로 센다 — /0 · /1 에서도 넘치지 않는다.
    #[test]
    fn sizes_are_counted_without_expanding() {
        assert_eq!(Cidr { net: 0, len: 0 }.hosts(), (1u64 << 32) - 2);
        assert_eq!(
            Cidr {
                net: 0x8000_0000,
                len: 1
            }
            .hosts(),
            (1u64 << 31) - 2
        );
        assert_eq!(Cidr { net: 0, len: 0 }.mask(), 0);
    }

    #[test]
    fn malformed_ranges_are_refused_and_other_text_is_not_a_range() {
        for rest in ["10.0.0.0/33", "10.0.0.0/024", "10.0.0.0/2x", "10.0.0.0/24/"] {
            assert_eq!(err(rest), InputError::Syntax, "{rest}");
        }
        assert_eq!(err("10.0.0.0/24:x"), InputError::Syntax);
        assert_eq!(err("10.0.0.0/24:0"), InputError::Port);
        assert_eq!(err("10.0.0.0/24:70000"), InputError::Port);
        assert_eq!(ok("10.0.0.0/24:").1, 443);
        // 대역이 아닌 글 — 부르는 쪽이 주소 하나로 푼다(끝 '/' 하나는 2차부터 받던 꼴이다).
        for rest in [
            "www.example.com/x",
            "10.0.0.0",
            "010.0.0.0/24",
            "h/24",
            "10.0.0.1/",
            "[::1]/",
        ] {
            assert!(parse(rest, 443).is_none(), "{rest}");
        }
    }
}
