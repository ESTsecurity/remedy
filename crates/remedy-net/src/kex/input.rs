//! 점검할 주소 — `https://호스트[:포트]` · `호스트[:포트]` 는 TLS(기본 443), `ssh://호스트[:포트]` 는 SSH(기본 22).
//!
//! 사용자가 적은 것만 연다. 경로 · 쿼리 · 계정 이름은 받지 않는다 — 키 교환에는 호스트와 포트만 쓰고, 계정 ·
//! 토큰이 결과 파일에 남지 않게 한다. 거절 문장에 적은 값을 되풀이하지 않는다.

use super::hello::sni_for;
use super::pace::MAX_TARGETS;
use crate::ask::{lines, Prompt};
use crate::url::input::{canonical, server_host, split_authority, InputError as UrlInputError};
use crate::url::wire::Peer;
use remedy_sdk::i18n::Lang;
use std::io::{BufRead, Write};
use std::net::IpAddr;

/// 어느 규약으로 묻는가.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Proto {
    Tls,
    Ssh,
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
}

impl InputError {
    #[cfg(test)]
    pub(crate) const ALL: [InputError; 7] = [
        InputError::Blank,
        InputError::Credentials,
        InputError::Path,
        InputError::Scheme,
        InputError::Syntax,
        InputError::Port,
        InputError::NonAscii,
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
        }
    }
}

impl Endpoint {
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
        let default_port = match proto {
            Proto::Tls => 443,
            Proto::Ssh => 22,
        };
        let (host, ip, port) = split_authority(authority, default_port).map_err(|e| match e {
            UrlInputError::Port => InputError::Port,
            UrlInputError::NonAscii => InputError::NonAscii,
            _ => InputError::Syntax,
        })?;
        Ok(Endpoint {
            proto,
            host,
            ip,
            port,
        })
    }

    fn tag(&self) -> &'static str {
        match self.proto {
            Proto::Tls => "tls",
            Proto::Ssh => "ssh",
        }
    }

    /// 중복을 가리는 열쇠 — `tls:host:port`. 호스트는 소문자, IP 는 한 꼴(`::ffff:` 접기), IPv6 는 괄호.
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

/// `--ask` — 주소를 한 줄에 하나씩 받는다. 하나도 받지 못했으면 빈 목록.
pub(crate) fn addresses(lang: Lang, input: &mut dyn BufRead, out: &mut dyn Write) -> Vec<String> {
    let prompt = Prompt {
        intro: lang.t(
            "점검할 주소를 한 줄에 하나씩 적으십시오. 다 적었으면 빈 줄에서 Enter 를 누릅니다 (50개까지).",
            "Type the addresses to check, one per line. Press Enter on an empty line when done (up to 50).",
        ),
        example: lang.t(
            "  TLS 는 호스트[:포트] 또는 https://호스트, SSH 는 ssh://호스트[:포트] 로 적습니다 — 예: www.example.com · ssh://192.0.2.10",
            "  TLS: host[:port] or https://host; SSH: ssh://host[:port] — e.g. www.example.com · ssh://192.0.2.10",
        ),
        label: lang.t("주소", "Address"),
    };
    let check = |s: &str| Endpoint::parse(s).map(|_| ()).map_err(|e| e.message(lang));
    lines(lang, &prompt, MAX_TARGETS, &check, input, out)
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
        // 같은 서버의 두 꼴은 열쇠가 같다.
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

    fn ask(typed: &str) -> (Vec<String>, String) {
        let mut out = Vec::new();
        let got = addresses(Lang::Ko, &mut typed.as_bytes(), &mut out);
        (got, String::from_utf8(out).unwrap())
    }

    #[test]
    fn the_kex_ask_takes_one_address_per_line_and_asks_again() {
        let (got, out) =
            ask("www.example.com\nhttp://bad.example\nssh://192.0.2.10\n\nignored.example\n");
        assert_eq!(got, vec!["www.example.com", "ssh://192.0.2.10"]);
        assert_eq!(out.matches("주소 2: ").count(), 2, "{out}");
        assert!(out.contains("https://, ssh://"), "{out}");
        let many: String = (0..60).map(|i| format!("h{i}.example\n")).collect();
        let (got, out) = ask(&many);
        assert_eq!(got.len(), 50);
        assert!(out.contains("50개를 다 받았습니다"), "{out}");
    }
}
