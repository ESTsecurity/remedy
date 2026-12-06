//! 연결 하나 — TCP 를 맺고, ClientHello(또는 SSH 식별 줄)를 보내고, 서버의 첫 답만 읽고 닫는다.
//!
//! 핸드셰이크를 끝내지 않고, 인증서를 받지도 검증하지도 않는다(그래서 `--cacert` 를 받지 않는다). 연결은
//! url 과 같은 [`Dialer`] 로 맺는다 — 이름 풀이 시한 · 멈춘 IP 관문 · 취소가 같다.
//!
//! **연결 단계 표지**: `connected` 는 TCP 연결을 맺은 뒤에만 불린다. 그래서 `connected` 를 부르지 않고 끝난 연결
//! 실패는 연결 맺기 단계의 것(닫힌 포트 · 닿지 않는 주소 · 연결 맺기 시간 초과)이고, 부른 뒤의 실패는 연결한 뒤
//! 읽기의 것이다. 점검은 이것으로 대역 주소의 '서비스 없음' 을 가른다(코어 1.34.0) — [`Fault`] · url 의
//! [`Failure`] 는 그대로다.

use super::hello::{client_hello, first_answer, Answer, Offer};
use super::input::Endpoint;
use super::ssh::{server_kexinit, SshAnswer, IDENT};
use crate::url::policy::Cancel;
#[cfg(test)]
use crate::url::wire::Resolve;
use crate::url::wire::{arm, classify, waiting, Dialer, Failure};
use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpStream};
use std::time::Instant;

/// 연결 하나의 시한 — `by` 는 전체(관문 앞에서 정한다), `connect` 는 TCP 연결 맺기까지(대역에서 펼친 주소는 관문을
/// 지난 뒤 3초 · 그 밖에는 `by` 와 같다). `connect` 는 `by` 를 넘지 않는다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Due {
    pub(crate) by: Instant,
    pub(crate) connect: Instant,
}

impl Due {
    /// 연결 맺기에 따로 시한을 두지 않는다.
    pub(crate) fn whole(by: Instant) -> Due {
        Due { by, connect: by }
    }
}

/// TLS 첫 응답의 상한 — url 의 응답 헤더 상한과 같다.
pub(crate) const MAX_TLS_READ: usize = 32 << 10;
/// SSH 의 식별 줄 + 첫 패킷 상한.
pub(crate) const MAX_SSH_READ: usize = 64 << 10;

/// 연결이 판정할 답까지 가지 못한 까닭.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    /// 연결 단계 — Stopped · Cancelled · Timeout · Dns · Refused · Closed · Other.
    Wire(Failure),
    /// 몇 바이트를 받은 뒤 끊겼다(EOF · RST) — 서버가 무언가 답은 했다.
    Truncated,
    /// TLS 레코드가 아니다. `ssh` 는 SSH 식별 줄로 시작했는가.
    NotTls { ssh: bool },
    /// 규약과 맞지 않는다.
    Malformed,
    /// 첫 응답이 상한(TLS 32 KiB · SSH 64 KiB)을 넘었다.
    TooLarge,
    /// 이 PC 의 난수를 얻지 못했다.
    Local,
}

impl Fault {
    /// 이 호스트로 더 연결하지 않을 까닭 — 시간 초과만. 끊김 · RST · 경보는 TLS 의 정상적인 거절일 수 있다
    /// (연결 2 의 RST 로 같은 호스트의 `ssh://` 를 막지 않는다).
    pub(crate) fn stops_server(self) -> bool {
        matches!(self, Fault::Wire(Failure::Timeout))
    }

    /// 서버가 무언가를 보냈는가 — 결과 줄의 확인 필요 문장을 가른다.
    pub(crate) fn answered(self) -> bool {
        !matches!(self, Fault::Wire(_) | Fault::Local)
    }
}

/// 연결 한 번. 시험은 서버 없이 답을 지어 넣는다.
pub(crate) trait Probe: Send + Sync {
    /// `connected` 는 TCP 연결을 맺으면 상대 IP 로 불린다(맺기 전의 실패에는 불리지 않는다 — 연결 단계 표지).
    /// 거짓이면 아무것도 보내지 않고 닫는다.
    fn tls(
        &self,
        ep: &Endpoint,
        offer: Offer,
        due: Due,
        cancel: &Cancel,
        connected: &mut dyn FnMut(IpAddr) -> bool,
    ) -> Result<Answer, Fault>;

    fn ssh(
        &self,
        ep: &Endpoint,
        due: Due,
        cancel: &Cancel,
        connected: &mut dyn FnMut(IpAddr) -> bool,
    ) -> Result<SshAnswer, Fault>;
}

/// 실제 통신.
pub(crate) struct Net {
    dialer: Dialer,
}

impl Net {
    pub(crate) fn system() -> Net {
        Net {
            dialer: Dialer::system(),
        }
    }

    /// 시험 — 모든 이름을 시험 서버로 돌린다.
    #[cfg(test)]
    pub(crate) fn resolving(resolve: Resolve) -> Net {
        Net {
            dialer: Dialer::resolving(resolve),
        }
    }
}

impl Probe for Net {
    fn tls(
        &self,
        ep: &Endpoint,
        offer: Offer,
        due: Due,
        cancel: &Cancel,
        connected: &mut dyn FnMut(IpAddr) -> bool,
    ) -> Result<Answer, Fault> {
        // 난수를 먼저 — 얻지 못하면 연결하지 않는다.
        let mut fresh = [0u8; 64];
        rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut fresh)
            .map_err(|_| Fault::Local)?;
        let mut random = [0u8; 32];
        let mut session_id = [0u8; 32];
        random.copy_from_slice(&fresh[..32]);
        session_id.copy_from_slice(&fresh[32..]);
        let sock = self
            .dialer
            .open(ep.peer(), due.by, due.connect, cancel, connected)
            .map_err(Fault::Wire)?;
        let hello = client_hello(offer, ep.sni(), &random, &session_id);
        send(&sock, &hello, due.by, cancel)?;
        // 답이 나오면 곧바로 닫는다 — 받지 않은 바이트가 남아 OS 가 RST 를 보내도 해롭지 않다.
        read_until(&sock, MAX_TLS_READ, due.by, cancel, &|b| {
            first_answer(b, offer, &session_id)
        })
    }

    fn ssh(
        &self,
        ep: &Endpoint,
        due: Due,
        cancel: &Cancel,
        connected: &mut dyn FnMut(IpAddr) -> bool,
    ) -> Result<SshAnswer, Fault> {
        let sock = self
            .dialer
            .open(ep.peer(), due.by, due.connect, cancel, connected)
            .map_err(Fault::Wire)?;
        send(&sock, IDENT, due.by, cancel)?;
        read_until(&sock, MAX_SSH_READ, due.by, cancel, &server_kexinit)
    }
}

fn send(sock: &TcpStream, bytes: &[u8], deadline: Instant, cancel: &Cancel) -> Result<(), Fault> {
    arm(sock, deadline, cancel).map_err(Fault::Wire)?;
    let mut io = sock;
    io.write_all(bytes).map_err(|e| Fault::Wire(classify(&e)))
}

/// 받은 바이트(처음부터)에서 답을 찾는다 — 모자라면 `Ok(None)`.
type Parse<'a, T> = dyn Fn(&[u8]) -> Result<Option<T>, Fault> + 'a;

/// 답이 나올 때까지 읽는다 — 읽기는 [`crate::url::policy::SLICE`] 씩 끊어 취소와 시한을 본다.
fn read_until<T>(
    sock: &TcpStream,
    cap: usize,
    deadline: Instant,
    cancel: &Cancel,
    parse: &Parse<'_, T>,
) -> Result<T, Fault> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut io = sock;
    loop {
        if let Some(answer) = parse(&buf)? {
            return Ok(answer);
        }
        if buf.len() >= cap {
            return Err(Fault::TooLarge);
        }
        arm(sock, deadline, cancel).map_err(Fault::Wire)?;
        let room = (cap - buf.len()).min(chunk.len());
        match io.read(&mut chunk[..room]) {
            Ok(0) => return Err(ended(&buf, Failure::Closed)),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if waiting(&e) || e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(ended(&buf, classify(&e))),
        }
    }
}

/// 끊김 — 받은 것이 있으면 서버가 답하다 만 것이다.
fn ended(buf: &[u8], failure: Failure) -> Fault {
    if failure == Failure::Closed && !buf.is_empty() {
        Fault::Truncated
    } else {
        Fault::Wire(failure)
    }
}
