//! kex 시험 — 실제 첫 응답 표본(`samples.txt`) · 가짜 서버로 탐침 · 명령 흐름 · 문체.

/// 실제 서버에서 받은 첫 응답 바이트(2026-12-05 · docker 의 OpenSSL 3.5.10 · OpenSSH 10.0p1 · 루프백).
const SAMPLES: &str = include_str!("samples.txt");

/// `NAME=<16진>` 한 줄의 바이트.
pub(crate) fn sample(name: &str) -> Vec<u8> {
    let hex = SAMPLES
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix('='))
        .unwrap_or_else(|| panic!("표본 {name} 이 없다"));
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("16진이 아니다"))
        .collect()
}

/// 127.0.0.1 의 가짜 TLS · SSH 서버로 실제 소켓을 지나는 탐침.
mod wire {
    use super::sample;
    use crate::kex::hello::{Answer, Offer};
    use crate::kex::input::Endpoint;
    use crate::kex::judge::{fault_reason, halt_reason, Why, Wire};
    use crate::kex::names::{SECP256R1, X25519};
    use crate::kex::pace::{Gate, Pacer};
    use crate::kex::probe::{Fault, Net, Probe};
    use crate::kex::report::{render, Target, Verdict};
    use crate::kex::scan::{not_allowed_sentence, timeout_sentence, Scan};
    use crate::kex::ssh::tests::{kexinit_payload, packet};
    use crate::kex::ssh::{SshAnswer, IDENT};
    use crate::url::policy::{Cancel, Halt};
    use crate::url::wire::Failure;
    use remedy_sdk::i18n::Lang;
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const SECOND: Duration = Duration::from_secs(1);
    const SHORT: Duration = Duration::from_millis(300);
    /// 같은 서버를 앞서 멈춘 주소의 할 일.
    const SAME_SERVER: &str = "같은 서버를 적은 위 줄의 할 일을 따른 뒤 다시 점검하십시오.";

    /// 답한 뒤 연결을 끝내는 법.
    #[derive(Debug, Clone, Copy)]
    enum End {
        Close,
        /// 상대가 닫을 때까지 아무 말 없이 기다린다.
        Hang,
        /// SO_LINGER 0 으로 닫아 FIN 이 아니라 RST 가 간다.
        Rst,
    }

    /// 연결 하나에 서버가 하는 일.
    #[derive(Debug, Clone)]
    struct Turn {
        bytes: Vec<u8>,
        end: End,
    }

    fn turn(bytes: Vec<u8>, end: End) -> Turn {
        Turn { bytes, end }
    }

    fn close(bytes: Vec<u8>) -> Turn {
        turn(bytes, End::Close)
    }

    struct Server {
        addr: SocketAddr,
        connections: Arc<AtomicUsize>,
        received: Arc<Mutex<BTreeMap<usize, Vec<u8>>>>,
    }

    /// 연결 n 번째(0부터)에 `turns[n]` — 모자라면 마지막 것을 되풀이한다.
    fn serve(turns: Vec<Turn>) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let received = Arc::new(Mutex::new(BTreeMap::new()));
        let (c, r) = (Arc::clone(&connections), Arc::clone(&received));
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let n = c.fetch_add(1, Ordering::SeqCst);
                let t = turns[n.min(turns.len() - 1)].clone();
                let r = Arc::clone(&r);
                std::thread::spawn(move || answer(stream, n, t, &r));
            }
        });
        Server {
            addr,
            connections,
            received,
        }
    }

    impl Server {
        /// 서버가 받은 연결 수 — 클라이언트가 끝난 뒤 서버 스레드가 따라올 틈을 준다.
        fn connections(&self) -> usize {
            std::thread::sleep(Duration::from_millis(150));
            self.connections.load(Ordering::SeqCst)
        }

        /// n 번째 연결(0부터)에서 받은 첫 메시지.
        fn received(&self, n: usize) -> Vec<u8> {
            let until = Instant::now() + 5 * SECOND;
            loop {
                if let Some(b) = self.received.lock().unwrap().get(&n) {
                    return b.clone();
                }
                assert!(Instant::now() < until, "연결 {n} 이 없다");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    fn answer(
        mut stream: TcpStream,
        n: usize,
        t: Turn,
        received: &Mutex<BTreeMap<usize, Vec<u8>>>,
    ) {
        let _ = stream.set_read_timeout(Some(3 * SECOND));
        let got = first_message(&mut stream);
        let mut bytes = t.bytes;
        echo_session_id(&mut bytes, &got);
        received.lock().unwrap().insert(n, got);
        let _ = stream.write_all(&bytes);
        let _ = stream.flush();
        match t.end {
            End::Close => {}
            End::Hang => {
                let mut b = [0u8; 256];
                while matches!(stream.read(&mut b), Ok(n) if n > 0) {}
            }
            End::Rst => {
                let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
            }
        }
    }

    /// 클라이언트의 첫 메시지 — TLS 레코드 하나 또는 줄 하나. 아무것도 보내지 않고 닫으면 빈 것.
    fn first_message(stream: &mut TcpStream) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 2048];
        while !complete(&buf) {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        buf
    }

    fn complete(buf: &[u8]) -> bool {
        match buf.first() {
            None => false,
            Some(0x16) => {
                buf.len() >= 5 && buf.len() >= 5 + usize::from(u16::from_be_bytes([buf[3], buf[4]]))
            }
            Some(_) => buf.contains(&b'\n'),
        }
    }

    /// 표본의 ServerHello · HRR 에 받은 session_id 를 넣는다 — 둘의 sid 자리(`[44..76]`)가 같다.
    fn echo_session_id(reply: &mut [u8], hello: &[u8]) {
        let has_sid = |b: &[u8]| b.len() >= 76 && b[0] == 0x16 && b[43] == 32;
        if has_sid(reply) && has_sid(hello) && reply[5] == 0x02 {
            reply[44..76].copy_from_slice(&hello[44..76]);
        }
    }

    /// 지어 낸 TLS 1.3 ServerHello — 그룹과 몫 길이만 맞춘다(몫은 0). sid 는 서버가 덮어쓴다.
    fn sh13(group: u16, share_len: usize) -> Vec<u8> {
        let mut ext = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33];
        ext.extend_from_slice(&((share_len + 4) as u16).to_be_bytes());
        ext.extend_from_slice(&group.to_be_bytes());
        ext.extend_from_slice(&(share_len as u16).to_be_bytes());
        ext.resize(ext.len() + share_len, 0);
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x5A; 32]);
        body.push(32);
        body.extend_from_slice(&[0u8; 32]);
        body.extend_from_slice(&[0x13, 0x01, 0x00]);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hs = vec![0x02];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x03];
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    fn x25519_hello() -> Vec<u8> {
        sh13(X25519, 32)
    }

    fn alert(description: u8) -> Vec<u8> {
        vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, description]
    }

    /// 고전 키 교환만 내는 SSH 서버의 첫 답.
    fn classic_kexinit() -> Vec<u8> {
        let mut out = b"SSH-2.0-OpenSSH_8.0\r\n".to_vec();
        out.extend(packet(&kexinit_payload(
            "curve25519-sha256,diffie-hellman-group14-sha256",
            &[],
        )));
        out
    }

    /// 모든 이름을 그 서버로.
    fn net(addr: SocketAddr) -> Net {
        Net::resolving(Arc::new(move |_, _| Ok(vec![addr])))
    }

    fn check(server: &Server, addresses: &[&str], timeout: Duration) -> Vec<Target> {
        check_with(&net(server.addr), addresses, timeout)
    }

    fn check_with(probe: &dyn Probe, addresses: &[&str], timeout: Duration) -> Vec<Target> {
        let far = Instant::now() + 60 * SECOND;
        let pacer = Pacer::with(Duration::ZERO, 100, far, Lang::Ko);
        scan_with(probe, &pacer, addresses, timeout)
    }

    fn scan_with(
        probe: &dyn Probe,
        gate: &dyn Gate,
        addresses: &[&str],
        timeout: Duration,
    ) -> Vec<Target> {
        let cancel = Cancel::default();
        let scan = Scan {
            probe,
            gate,
            cancel: &cancel,
            timeout,
            lang: Lang::Ko,
        };
        let raw: Vec<String> = addresses.iter().map(|s| s.to_string()).collect();
        scan.run(&raw, &mut |_| {})
    }

    fn one(turns: Vec<Turn>, address: &str, timeout: Duration) -> (Target, Server) {
        let server = serve(turns);
        let mut out = check(&server, &[address], timeout);
        assert_eq!(out.len(), 1);
        (out.remove(0), server)
    }

    fn tls_fault(f: Fault) -> String {
        fault_reason(f, Wire::Tls, Lang::Ko).to_string()
    }

    #[test]
    fn the_hybrid_group_chosen_by_the_server_is_applied() {
        let (t, server) = one(
            vec![close(sample("TLS_SH13_X25519MLKEM768"))],
            "hybrid.example",
            SECOND,
        );
        assert_eq!(t.verdict, Verdict::Applied, "{t:?}");
        assert_eq!(t.chosen.as_deref(), Some("X25519MLKEM768"));
        assert_eq!(server.connections(), 1, "적용이면 연결 2 가 없다");
        assert_eq!(t.addresses, vec!["127.0.0.1"]);
        assert_eq!(server.received(0)[0], 0x16, "ClientHello 가 아니다");
    }

    #[test]
    fn pq_accepted_only_when_alone_is_not_applied_with_a_support_line() {
        let (t, server) = one(
            vec![close(x25519_hello()), close(sample("TLS_SH13_PQ_CONN2"))],
            "classic.example",
            SECOND,
        );
        assert_eq!(t.verdict, Verdict::NotApplied, "{t:?}");
        assert_eq!(t.pq_supported, Some(true));
        assert!(
            t.support
                .as_deref()
                .is_some_and(|s| s.contains("지원합니다")),
            "{t:?}"
        );
        assert_eq!(t.chosen.as_deref(), Some("X25519"));
        assert_eq!(server.connections(), 2);
        assert_eq!(t.exchanges.len(), 2);
    }

    #[test]
    fn alert_40_on_the_pq_only_offer_is_not_applied() {
        let (t, _) = one(
            vec![close(x25519_hello()), close(sample("TLS_ALERT_40"))],
            "old.example",
            SECOND,
        );
        assert_eq!(t.verdict, Verdict::NotApplied, "{t:?}");
        assert_eq!(t.pq_supported, Some(false));
        assert_eq!(t.support, None);
    }

    #[test]
    fn a_classic_retry_goes_to_the_second_connection() {
        let (t, server) = one(
            vec![close(sample("TLS_HRR_P256")), close(sample("TLS_ALERT_40"))],
            "retry.example",
            SECOND,
        );
        assert_eq!(t.verdict, Verdict::NotApplied, "{t:?}");
        assert_eq!(t.chosen.as_deref(), Some("secp256r1"));
        assert_eq!(server.connections(), 2);
        let why = Why::ClassicRefused {
            group: SECP256R1,
            alert: 40,
        };
        assert_eq!(t.reason, why.reason(Lang::Ko));
    }

    #[test]
    fn a_tls12_only_server_is_not_applied() {
        let (t, server) = one(
            vec![close(sample("TLS_SH12")), close(sample("TLS_ALERT_70"))],
            "tls12.example",
            SECOND,
        );
        assert_eq!(t.verdict, Verdict::NotApplied, "{t:?}");
        assert_eq!(t.reason, Why::Tls12.reason(Lang::Ko));
        assert_eq!(t.pq_supported, Some(false));
        assert_eq!(server.connections(), 2);
    }

    #[test]
    fn silence_reset_or_alert_80_needs_review() {
        let (silent, _) = one(vec![turn(Vec::new(), End::Hang)], "silent.example", SHORT);
        assert_eq!(silent.verdict, Verdict::ReviewRequired);
        assert_eq!(silent.reason, tls_fault(Fault::Wire(Failure::Timeout)));
        assert!(!silent.answered);

        let (reset, _) = one(vec![turn(Vec::new(), End::Rst)], "reset.example", SECOND);
        assert_eq!(reset.verdict, Verdict::ReviewRequired, "{reset:?}");
        assert!(!reset.answered, "{reset:?}");

        let (odd, server) = one(
            vec![close(x25519_hello()), close(alert(80))],
            "odd.example",
            SECOND,
        );
        assert_eq!(odd.verdict, Verdict::ReviewRequired, "{odd:?}");
        assert!(odd.answered);
        assert_eq!(odd.chosen.as_deref(), Some("X25519"));
        assert_eq!(server.connections(), 2);
    }

    #[test]
    fn an_ssh_server_on_a_tls_address_is_named() {
        let (t, _) = one(
            vec![close(sample("SSH_OPENSSH10_KEXINIT"))],
            "ssh-on-443.example",
            SECOND,
        );
        assert_eq!(t.verdict, Verdict::ReviewRequired);
        assert_eq!(t.reason, tls_fault(Fault::NotTls { ssh: true }));
        assert!(t.answered);
    }

    #[test]
    fn the_first_answer_is_capped_at_32_kib() {
        let flood: Vec<u8> = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01].repeat(7000);
        let (t, _) = one(vec![close(flood)], "flood.example", 5 * SECOND);
        assert_eq!(t.verdict, Verdict::ReviewRequired);
        assert_eq!(t.reason, tls_fault(Fault::TooLarge));
    }

    #[test]
    fn cancel_ends_a_blocked_read_within_a_slice() {
        let server = serve(vec![turn(Vec::new(), End::Hang)]);
        let net = net(server.addr);
        let ep = Endpoint::parse("hang.example").unwrap();
        let cancel = Cancel::default();
        let c = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            c.set();
        });
        let start = Instant::now();
        let r = net.tls(
            &ep,
            Offer::Common,
            Instant::now() + 10 * SECOND,
            &cancel,
            &mut |_| true,
        );
        assert_eq!(r, Err(Fault::Wire(Failure::Cancelled)));
        assert!(start.elapsed() < SECOND, "{:?}", start.elapsed());
    }

    #[test]
    fn ssh_sends_its_identification_first_and_reads_kexinit() {
        let (t, server) = one(
            vec![close(sample("SSH_OPENSSH10_KEXINIT"))],
            "ssh://ssh.example",
            SECOND,
        );
        assert_eq!(server.received(0), IDENT, "식별 줄이 먼저가 아니다");
        assert_eq!(t.verdict, Verdict::Applied, "{t:?}");
        assert_eq!(t.chosen.as_deref(), Some("mlkem768x25519-sha256"));
        assert!(t.server_kex.iter().any(|k| k == "sntrup761x25519-sha512"));
    }

    #[test]
    fn ssh_makes_one_connection_per_address() {
        let (t, server) = one(
            vec![close(classic_kexinit())],
            "ssh://old-ssh.example",
            SECOND,
        );
        assert_eq!(t.verdict, Verdict::NotApplied, "{t:?}");
        assert_eq!(t.chosen.as_deref(), Some("curve25519-sha256"));
        assert_eq!(t.pq_supported, Some(false));
        assert_eq!(server.connections(), 1);
    }

    #[test]
    fn a_non_ssh_banner_then_close_needs_review_with_an_answer() {
        let (t, _) = one(
            vec![close(b"220 mail.example ESMTP\r\n".to_vec())],
            "ssh://mail.example:25",
            SECOND,
        );
        assert_eq!(t.verdict, Verdict::ReviewRequired);
        assert_eq!(
            t.reason,
            fault_reason(Fault::Truncated, Wire::Ssh, Lang::Ko)
        );
        assert!(t.answered);
    }

    /// url 의 `a_stopped_ip_gets_no_bytes_even_under_a_new_name` 을 옮겼다.
    #[test]
    fn a_stopped_ip_gets_no_bytes_even_under_a_new_name() {
        let server = serve(vec![
            turn(Vec::new(), End::Hang),
            close(sample("TLS_SH13_X25519MLKEM768")),
        ]);
        let out = check(&server, &["a.example", "b.example"], SHORT);
        assert_eq!(out[0].reason, tls_fault(Fault::Wire(Failure::Timeout)));
        assert_eq!(out[1].reason, tls_fault(Fault::Wire(Failure::Stopped)));
        assert_eq!(out[1].action, SAME_SERVER);
        assert_eq!(out[1].addresses, vec!["127.0.0.1"]);
        assert!(server.received(1).is_empty(), "멈춘 IP 가 바이트를 받았다");
        assert_eq!(server.connections(), 2);
    }

    /// 연결 단계에서 시간 초과를 내는 IP 주소와, 그 IP 로 풀리는 이름 — 이름 쪽이 바이트를 보낸 수를 센다.
    struct ConnectTimeout {
        ip: IpAddr,
        sent: AtomicUsize,
    }

    impl ConnectTimeout {
        fn fault(&self, ep: &Endpoint, connected: &mut dyn FnMut(IpAddr) -> bool) -> Fault {
            if ep.ip.is_some() {
                // TCP 연결을 맺기 전에 시한이 지났다 — `connected` 를 부르지 않는다.
                return Fault::Wire(Failure::Timeout);
            }
            if !connected(self.ip) {
                return Fault::Wire(Failure::Stopped);
            }
            self.sent.fetch_add(1, Ordering::SeqCst);
            Fault::Wire(Failure::Closed)
        }
    }

    impl Probe for ConnectTimeout {
        fn tls(
            &self,
            ep: &Endpoint,
            _offer: Offer,
            _deadline: Instant,
            _cancel: &Cancel,
            connected: &mut dyn FnMut(IpAddr) -> bool,
        ) -> Result<Answer, Fault> {
            Err(self.fault(ep, connected))
        }

        fn ssh(
            &self,
            ep: &Endpoint,
            _deadline: Instant,
            _cancel: &Cancel,
            connected: &mut dyn FnMut(IpAddr) -> bool,
        ) -> Result<SshAnswer, Fault> {
            Err(self.fault(ep, connected))
        }
    }

    /// IP 를 그대로 적은 주소가 연결 단계에서 시간을 넘겼다 — 상대 IP 를 적지 못했어도 같은 IP 로 풀리는
    /// 이름은 아무것도 보내지 않는다.
    #[test]
    fn a_connect_timeout_on_an_ip_address_stops_names_that_reach_that_ip() {
        let probe = ConnectTimeout {
            ip: IpAddr::from([192, 0, 2, 10]),
            sent: AtomicUsize::new(0),
        };
        let out = check_with(&probe, &["192.0.2.10:443", "ssh://srv.example"], SECOND);
        assert_eq!(out[0].reason, tls_fault(Fault::Wire(Failure::Timeout)));
        assert!(out[0].addresses.is_empty(), "{:?}", out[0]);
        assert_eq!(
            out[1].reason,
            fault_reason(Fault::Wire(Failure::Stopped), Wire::Ssh, Lang::Ko),
            "{:?}",
            out[1]
        );
        assert_eq!(out[1].addresses, vec!["192.0.2.10"]);
        assert_eq!(probe.sent.load(Ordering::SeqCst), 0, "멈춘 IP 에 보냈다");
    }

    /// 관문이 실행 10분 제한으로 멈췄다 — 같은 서버의 뒤 주소는 서버가 답하지 않았다고 적지 않는다.
    #[test]
    fn a_run_deadline_stop_names_the_deadline_for_the_same_server() {
        let server = serve(vec![close(sample("TLS_SH13_X25519MLKEM768"))]);
        let passed = Pacer::with(Duration::ZERO, 100, Instant::now(), Lang::Ko);
        let out = scan_with(
            &net(server.addr),
            &passed,
            &["a.example", "ssh://a.example"],
            SECOND,
        );
        let deadline = halt_reason(Halt::RunDeadline, Lang::Ko);
        assert_eq!(out[0].reason, deadline);
        assert_eq!(out[1].reason, deadline, "{:?}", out[1]);
        assert_ne!(out[1].reason, timeout_sentence(Lang::Ko));
        assert_eq!(out[1].action, SAME_SERVER);
        assert_eq!(server.connections(), 0);
    }

    /// OpenSSH 9.7 까지의 MaxStartups 거절 — 'Not allowed at this time' 처럼 같은 서버에 더 붙지 않는다.
    #[test]
    fn exceeded_maxstartups_stops_the_host_like_not_allowed() {
        let server = serve(vec![close(b"Exceeded MaxStartups\r\n".to_vec())]);
        let out = check(
            &server,
            &[
                "ssh://busy.example",
                "ssh://busy.example:2222",
                "busy.example",
            ],
            SECOND,
        );
        assert_eq!(out[0].verdict, Verdict::ReviewRequired, "{:?}", out[0]);
        assert_eq!(out[0].reason, Why::NotAllowed.reason(Lang::Ko));
        assert_eq!(out[0].action, "잠시 뒤 다시 점검하십시오.");
        assert!(out[0].answered);
        for t in &out[1..] {
            assert_eq!(t.reason, not_allowed_sentence(Lang::Ko), "{t:?}");
            assert_eq!(t.action, SAME_SERVER, "{t:?}");
        }
        assert_eq!(server.connections(), 1, "멈춘 서버에 다시 붙었다");
    }

    /// 서버가 이름을 64개 넘게 보냈다 — 결과 파일은 앞 64개를 싣고, 화면의 수는 자르기 전의 것이다.
    #[test]
    fn the_server_kex_count_is_taken_before_the_cap() {
        let names: Vec<String> = (0..70).map(|i| format!("kex{i}@example.com")).collect();
        let mut bytes = b"SSH-2.0-OpenSSH_8.0\r\n".to_vec();
        bytes.extend(packet(&kexinit_payload(&names.join(","), &[])));
        let (t, _) = one(vec![close(bytes)], "ssh://many.example", SECOND);
        assert_eq!(t.server_kex.len(), 64, "{t:?}");
        assert_eq!(t.server_kex_total, 70);
        let ko = render(&t, 1, 1, Lang::Ko);
        assert!(ko.contains("(모두 70개)"), "{ko}");
        let en = render(&t, 1, 1, Lang::En);
        assert!(en.contains("(70 in all)"), "{en}");
    }

    #[test]
    fn a_reset_on_the_pq_only_offer_does_not_stop_the_host() {
        let tls = serve(vec![close(x25519_hello()), turn(Vec::new(), End::Rst)]);
        let ssh = serve(vec![close(sample("SSH_OPENSSH10_KEXINIT"))]);
        let (t, s) = (tls.addr, ssh.addr);
        let net = Net::resolving(Arc::new(move |host, _| {
            Ok(vec![if host == "tls.example" { t } else { s }])
        }));
        let out = check_with(&net, &["tls.example", "ssh://ssh.example"], SECOND);
        assert_eq!(out[0].verdict, Verdict::ReviewRequired, "{:?}", out[0]);
        assert_eq!(out[1].verdict, Verdict::Applied, "{:?}", out[1]);
        assert_eq!(ssh.connections(), 1, "같은 IP 의 SSH 를 막았다");
    }

    /// 표본의 ServerHello 는 sid 를 덮어쓰지 않으면 받지 않는다 — 가짜 서버가 sid 를 맞춰 주는지 본다.
    #[test]
    fn the_fake_server_echoes_the_session_id() {
        let server = serve(vec![close(sample("TLS_SH13_X25519MLKEM768"))]);
        let ep = Endpoint::parse("echo.example").unwrap();
        let r = net(server.addr).tls(
            &ep,
            Offer::Common,
            Instant::now() + SECOND,
            &Cancel::default(),
            &mut |_| true,
        );
        assert_eq!(r, Ok(Answer::Hello13 { group: 0x11EC }));
    }
}

/// 명령 흐름 — 가짜 탐침을 넣고 `execute` 를 돈다.
mod flow {
    use crate::consent::Answer as Consent;
    use crate::kex::args::Options;
    use crate::kex::hello::{Answer, Offer};
    use crate::kex::input::Endpoint;
    use crate::kex::names::{X25519, X25519MLKEM768};
    use crate::kex::probe::{Fault, Probe};
    use crate::kex::report::{Offer as Sent, Verdict};
    use crate::kex::ssh::SshAnswer;
    use crate::kex::{execute, Wiring};
    use crate::url::policy::Cancel;
    use crate::url::wire::Failure;
    use crate::Outcome;
    use remedy_sdk::i18n::Lang;
    use std::net::IpAddr;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    /// 이름마다 정해 둔 답을 내는 탐침 — 부른 수를 센다. `hang` 만큼 취소를 보지 않고 막힌다.
    struct Fake {
        calls: AtomicUsize,
        hang: Duration,
    }

    impl Fake {
        fn enter(&self, connected: &mut dyn FnMut(IpAddr) -> bool) -> Result<(), Fault> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if !connected(IpAddr::from([127, 0, 0, 1])) {
                return Err(Fault::Wire(Failure::Stopped));
            }
            std::thread::sleep(self.hang);
            Ok(())
        }
    }

    impl Probe for Fake {
        fn tls(
            &self,
            ep: &Endpoint,
            offer: Offer,
            _deadline: Instant,
            _cancel: &Cancel,
            connected: &mut dyn FnMut(IpAddr) -> bool,
        ) -> Result<Answer, Fault> {
            self.enter(connected)?;
            let hybrid = Ok(Answer::Hello13 {
                group: X25519MLKEM768,
            });
            match (ep.host.as_str(), offer) {
                ("pq.example", _) | ("supported.example", Offer::PqOnly) => hybrid,
                ("classic.example", Offer::PqOnly) => Ok(Answer::Alert {
                    level: 2,
                    description: 40,
                }),
                ("classic.example" | "supported.example", _) => {
                    Ok(Answer::Hello13 { group: X25519 })
                }
                ("odd.example", _) => Ok(Answer::Alert {
                    level: 2,
                    description: 80,
                }),
                _ => Err(Fault::Wire(Failure::Refused)),
            }
        }

        fn ssh(
            &self,
            ep: &Endpoint,
            _deadline: Instant,
            _cancel: &Cancel,
            connected: &mut dyn FnMut(IpAddr) -> bool,
        ) -> Result<SshAnswer, Fault> {
            self.enter(connected)?;
            let kex = |names: &[&str]| SshAnswer::KexInit {
                kex: names.iter().map(|s| s.to_string()).collect(),
            };
            match ep.host.as_str() {
                "ssh-pq.example" => Ok(kex(&["mlkem768x25519-sha256", "curve25519-sha256"])),
                "ssh-classic.example" => Ok(kex(&[
                    "curve25519-sha256",
                    "sntrup761x25519-sha512@openssh.com",
                ])),
                _ => Err(Fault::Wire(Failure::Refused)),
            }
        }
    }

    /// 한 번의 실행이 남긴 것.
    struct Ran {
        outcome: Outcome,
        screen: String,
        report: Option<serde_json::Value>,
        calls: usize,
        folder: bool,
    }

    fn scratch() -> PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("remedy-net-kex-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn run(addresses: &[&str], consent: Consent, lang: Lang) -> Ran {
        run_with(addresses, consent, lang, Duration::ZERO, None)
    }

    fn run_with(
        addresses: &[&str],
        consent: Consent,
        lang: Lang,
        hang: Duration,
        cancel_after: Option<Duration>,
    ) -> Ran {
        let dir = scratch();
        let fake = Arc::new(Fake {
            calls: AtomicUsize::new(0),
            hang,
        });
        let cancel = Cancel::default();
        if let Some(after) = cancel_after {
            let c = cancel.clone();
            std::thread::spawn(move || {
                std::thread::sleep(after);
                c.set();
            });
        }
        let w = Wiring {
            probe: Arc::clone(&fake) as Arc<dyn Probe>,
            interval: Duration::ZERO,
            timeout: Duration::from_secs(5),
            cancel,
            arm: false,
        };
        let o = Options {
            targets: addresses.iter().map(|s| s.to_string()).collect(),
            consent: Some(consent),
            out_dir: dir.to_string_lossy().into_owned(),
            ask: false,
        };
        let mut out = Vec::new();
        let outcome = execute(o, lang, w, &mut &b""[..], &mut out);
        let screen = String::from_utf8(out).unwrap();
        let folder = dir.exists();
        let report = folder.then(|| read_report(&dir)).flatten();
        let _ = std::fs::remove_dir_all(&dir);
        let saved = report.as_ref().map(|j| j.to_string()).unwrap_or_default();
        for text in [&screen, &saved] {
            assert!(!text.contains("취약"), "'취약' 을 썼다: {text}");
            assert!(!text.to_lowercase().contains("vulnerab"), "{text}");
        }
        Ran {
            outcome,
            screen,
            report,
            calls: fake.calls.load(Ordering::SeqCst),
            folder,
        }
    }

    fn read_report(dir: &std::path::Path) -> Option<serde_json::Value> {
        let files: Vec<PathBuf> = std::fs::read_dir(dir)
            .ok()?
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                let name = p.file_name().unwrap().to_string_lossy().into_owned();
                name.starts_with("remedy-net-kex-") && name.ends_with(".json")
            })
            .collect();
        assert!(files.len() <= 1, "결과 파일이 여럿이다: {files:?}");
        let bytes = std::fs::read(files.first()?).unwrap();
        Some(serde_json::from_slice(&bytes).unwrap())
    }

    #[test]
    fn declining_runs_nothing_and_makes_no_folder() {
        let r = run(&["pq.example"], Consent::No, Lang::Ko);
        assert_eq!(r.outcome, Outcome::BadInput);
        assert_eq!(r.calls, 0, "동의하지 않았는데 연결했다");
        assert!(!r.folder, "결과 폴더를 만들었다");
        assert!(r.screen.contains("점검을 취소했습니다."), "{}", r.screen);
    }

    #[test]
    fn a_finished_run_is_shown_and_saved_with_the_aggregate_verdict() {
        let cases: [(&[&str], Outcome, &str); 3] = [
            (&["pq.example"], Outcome::Clear, "applied"),
            (
                &["pq.example", "classic.example"],
                Outcome::Vulnerable,
                "not_applied",
            ),
            (
                &["pq.example", "odd.example"],
                Outcome::Review,
                "review_required",
            ),
        ];
        for (addresses, outcome, verdict) in cases {
            let r = run(addresses, Consent::Yes, Lang::Ko);
            assert_eq!(r.outcome, outcome, "{}", r.screen);
            let j = r.report.expect("결과 파일이 없다");
            assert_eq!(j["schema_version"], 1);
            assert_eq!(j["command"], "kex");
            assert_eq!(j["verdict"], verdict);
            assert_eq!(j["exit_code"], outcome.exit().code());
            assert_eq!(j["interrupted"], false);
            assert_eq!(
                j["basis"]["tls_applied"],
                serde_json::json!(["X25519MLKEM768"])
            );
            assert_eq!(j["basis"]["ssh_reference"], "OpenSSH_10.0p2");
            assert_eq!(j["targets"].as_array().unwrap().len(), addresses.len());
            assert!(
                r.screen.contains(&format!("[{0}/{0}]", addresses.len())),
                "{}",
                r.screen
            );
        }
    }

    #[test]
    fn the_result_line_uses_the_adoption_words() {
        let cases: [(&[&str], &str); 4] = [
            (&["pq.example"], "미적용 항목을 찾지 못했습니다."),
            (&["classic.example"], "미적용 항목이 있습니다."),
            (&["odd.example"], "적용 여부를 가릴 근거가 없습니다."),
            (&["closed.example"], "다 보지 못해"),
        ];
        for (addresses, line) in cases {
            let r = run(addresses, Consent::Yes, Lang::Ko);
            assert!(r.screen.contains(line), "{addresses:?}: {}", r.screen);
        }
        let r = run(&["supported.example"], Consent::Yes, Lang::Ko);
        assert!(r.screen.contains("PQC 를 지원합니다"), "{}", r.screen);
    }

    #[test]
    fn an_interrupted_run_lists_every_address_it_did_not_finish() {
        let r = run_with(
            &["a.example", "b.example", "c.example"],
            Consent::Yes,
            Lang::Ko,
            Duration::from_secs(3),
            Some(Duration::from_millis(200)),
        );
        assert_eq!(r.outcome, Outcome::Review, "{}", r.screen);
        assert!(r.screen.contains("다 보지 못해"), "{}", r.screen);
        assert!(r.screen.contains("[3/3]"), "{}", r.screen);
        let j = r.report.expect("결과 파일이 없다");
        assert_eq!(j["interrupted"], true);
        let why = "사용자가 취소해 점검을 멈췄습니다.";
        let targets = j["targets"].as_array().unwrap();
        assert_eq!(targets.len(), 3);
        for t in targets {
            assert_eq!(t["verdict"], "review_required", "{t}");
            assert_eq!(t["reason"], why, "{t}");
            // 손대지 못한 주소도 보지 못한 것에 멈춘 까닭을 싣는다.
            assert_eq!(t["gaps"], serde_json::json!([why]), "{t}");
            // 할 일은 주소 · 포트가 아니라 멈춘 까닭을 본다.
            assert_eq!(
                t["action"], "중단한 까닭을 확인한 뒤 같은 주소로 다시 점검하십시오.",
                "{t}"
            );
        }
        // 화면은 주소마다 한 번만 적는다 — 까닭과 같은 gaps 줄을 다시 세우지 않는다.
        assert_eq!(r.screen.matches(why).count(), 3, "{}", r.screen);
    }

    /// 취소한 뒤 점검 스레드가 유예 안에 끝난 실행 — 대상은 다 있고, 멈춘 까닭은 한계 문장 맨 앞에 선다.
    #[test]
    fn a_cancelled_run_that_finishes_in_grace_says_why_it_stopped() {
        let r = run_with(
            &["a.example", "b.example", "c.example"],
            Consent::Yes,
            Lang::Ko,
            Duration::from_millis(300),
            Some(Duration::from_millis(100)),
        );
        let why = "사용자가 취소해 점검을 멈췄습니다.";
        let j = r.report.expect("결과 파일이 없다");
        assert_eq!(j["interrupted"], true, "{j}");
        assert_eq!(j["limitations"][0], why, "{j}");
        let targets = j["targets"].as_array().unwrap();
        assert_eq!(targets.len(), 3);
        // 유예 안에 끝났다 — 뒤 주소의 까닭은 점검 스레드가 적은 취소 문장이다.
        let cancelled = "점검을 취소했거나 실행 시한이 지나 서버의 답을 받기 전에 멈췄습니다.";
        for t in &targets[1..] {
            assert_eq!(t["reason"], cancelled, "{t}");
        }
        assert_eq!(r.calls, 1, "취소한 뒤에 연결했다");
        let end = r.screen.split("\n\n").last().unwrap_or_default();
        assert!(end.starts_with(why), "{}", r.screen);
        assert!(r.screen.contains("다 보지 못해"), "{}", r.screen);
    }

    #[test]
    fn no_screen_or_report_says_vulnerable() {
        let every = [
            "pq.example",
            "classic.example",
            "supported.example",
            "odd.example",
            "closed.example",
            "ssh://ssh-pq.example",
            "ssh://ssh-classic.example",
            "ssh://closed.example",
        ];
        for lang in [Lang::Ko, Lang::En] {
            // 검사는 run 이 모든 실행에서 한다.
            let r = run(&every, Consent::Yes, lang);
            assert_eq!(r.outcome, Outcome::Vulnerable, "{}", r.screen);
            assert_eq!(r.calls, 10, "TLS 고전 둘은 연결 2 까지");
        }
    }

    #[test]
    fn verdicts_serialize_in_snake_case() {
        let s = |v: serde_json::Value| v.as_str().unwrap().to_string();
        assert_eq!(
            s(serde_json::to_value(Verdict::Applied).unwrap()),
            "applied"
        );
        assert_eq!(
            s(serde_json::to_value(Verdict::NotApplied).unwrap()),
            "not_applied"
        );
        assert_eq!(
            s(serde_json::to_value(Verdict::ReviewRequired).unwrap()),
            "review_required"
        );
        assert_eq!(s(serde_json::to_value(Sent::PqOnly).unwrap()), "pq_only");
    }
}

/// 문체 — 화면 · 결과 파일에 나가는 문장이 두 언어에 다 있고, 한국어는 합쇼체로 끝난다.
mod style {
    use crate::kex::args::cacert_refusal;
    use crate::kex::hello::Answer;
    use crate::kex::input::InputError;
    use crate::kex::judge::{halt_reason, Judgement, Why, Wire};
    use crate::kex::names::{SECP256R1, X25519};
    use crate::kex::probe::Fault;
    use crate::kex::report::Verdict;
    use crate::kex::scan::{not_allowed_sentence, timeout_sentence};
    use crate::kex::{log_limitation, ssh_limitation, start_line, stop_reason, tls_limitation};
    use crate::url::policy::{Cancel, Halt};
    use crate::url::wire::Failure;
    use remedy_sdk::i18n::Lang;
    use std::time::{Duration, Instant};

    const FORBIDDEN: [&str; 9] = [
        "취약",
        "주세요",
        "꾸러미",
        "금고",
        "열쇠",
        "파괴",
        "흔적",
        "회차",
        "저널",
    ];
    const HALTS: [Halt; 4] = [
        Halt::Limit,
        Halt::UrlDeadline,
        Halt::RunDeadline,
        Halt::Cancelled,
    ];

    fn faults() -> Vec<Fault> {
        let mut v: Vec<Fault> = [
            Failure::Stopped,
            Failure::Cancelled,
            Failure::Timeout,
            Failure::Dns,
            Failure::Refused,
            Failure::Certificate,
            Failure::Tls,
            Failure::Closed,
            Failure::Malformed,
            Failure::TooLarge,
            Failure::Other,
        ]
        .map(Fault::Wire)
        .to_vec();
        v.extend([
            Fault::Truncated,
            Fault::NotTls { ssh: true },
            Fault::NotTls { ssh: false },
            Fault::Malformed,
            Fault::TooLarge,
            Fault::Local,
        ]);
        v
    }

    fn whys() -> Vec<Why> {
        let mut v = vec![
            Why::Hybrid,
            Why::ClassicSupported { group: X25519 },
            Why::ClassicRefused {
                group: X25519,
                alert: 40,
            },
            Why::Tls12,
            Why::FirstAlert { alert: 80 },
            Why::CookieRetry,
            Why::OddRetry,
            Why::Downgrade,
            Why::SecondUnclear {
                group: X25519,
                second: Err(Fault::Wire(Failure::Closed)),
            },
            Why::SecondUnclear {
                group: X25519,
                second: Err(Fault::Wire(Failure::Cancelled)),
            },
            Why::SecondUnclear {
                group: SECP256R1,
                second: Ok(Answer::Alert {
                    level: 2,
                    description: 80,
                }),
            },
            Why::SshPq {
                name: "mlkem768x25519-sha256",
            },
            Why::SshClassic {
                name: Some("curve25519-sha256"),
            },
            Why::SshClassic { name: None },
            Why::NotAllowed,
            Why::Disconnect,
            Why::NotSsh2,
        ];
        for fault in faults() {
            for wire in [Wire::Tls, Wire::Ssh] {
                v.push(Why::Fault { fault, wire });
            }
        }
        v.extend(HALTS.map(|halt| Why::Halted { halt }));
        v
    }

    /// (한국어, 영어) 짝 — 같은 짝은 한 번.
    fn add(v: &mut Vec<(String, String)>, f: &dyn Fn(Lang) -> String) {
        let pair = (f(Lang::Ko), f(Lang::En));
        if !v.contains(&pair) {
            v.push(pair);
        }
    }

    fn judgements(why: &Why) -> Vec<Judgement> {
        let mut v = Vec::new();
        for verdict in [
            Verdict::Applied,
            Verdict::NotApplied,
            Verdict::ReviewRequired,
        ] {
            for pq_supported in [Some(true), Some(false), None] {
                for answered in [true, false] {
                    v.push(Judgement {
                        verdict,
                        why: why.clone(),
                        chosen: None,
                        pq_supported,
                        pq_names: vec!["mlkem768x25519-sha256".to_string()],
                        answered,
                    });
                }
            }
        }
        v
    }

    fn sentences() -> Vec<(String, String)> {
        let mut v = Vec::new();
        for why in whys() {
            add(&mut v, &|l| why.reason(l));
            for j in judgements(&why) {
                add(&mut v, &|l| j.action(l).to_string());
                if j.support(Lang::Ko).is_some() {
                    add(&mut v, &|l| j.support(l).unwrap());
                }
            }
        }
        for halt in HALTS {
            add(&mut v, &|l| halt_reason(halt, l).to_string());
        }
        add(&mut v, &|l| timeout_sentence(l).to_string());
        add(&mut v, &|l| not_allowed_sentence(l).to_string());
        add(&mut v, &|l| {
            let c = Cancel::default();
            c.set();
            stop_reason(&c, Instant::now() + Duration::from_secs(60), l)
                .unwrap()
                .to_string()
        });
        add(&mut v, &|l| {
            stop_reason(&Cancel::default(), Instant::now(), l)
                .unwrap()
                .to_string()
        });
        add(&mut v, &|l| tls_limitation(l).to_string());
        add(&mut v, &|l| ssh_limitation(l).to_string());
        add(&mut v, &|l| log_limitation(l).to_string());
        for e in InputError::ALL {
            add(&mut v, &|l| e.message(l).to_string());
        }
        add(&mut v, &|l| cacert_refusal(l).to_string());
        add(&mut v, &|l| start_line(3, l));
        v
    }

    fn hangul(c: char) -> bool {
        ('\u{AC00}'..='\u{D7A3}').contains(&c) || ('\u{3131}'..='\u{318E}').contains(&c)
    }

    #[test]
    fn every_sentence_exists_in_both_languages() {
        let all = sentences();
        assert!(all.len() > 60, "모은 문장이 적다: {}", all.len());
        for (ko, en) in &all {
            assert!(
                ko.ends_with("니다.") || ko.ends_with("십시오."),
                "합쇼체가 아니다: {ko}"
            );
            assert!(!en.chars().any(hangul), "영어에 한글: {en}");
            assert!(!en.is_empty() && ko != en, "{ko}");
            for w in FORBIDDEN {
                assert!(!ko.contains(w) && !en.contains(w), "{w}: {ko}");
            }
        }
        for verdict in [
            Verdict::Applied,
            Verdict::NotApplied,
            Verdict::ReviewRequired,
        ] {
            let (ko, en) = (verdict.word(Lang::Ko), verdict.word(Lang::En));
            assert!(FORBIDDEN.iter().all(|w| !ko.contains(w)), "{ko}");
            assert!(!en.chars().any(hangul), "{en}");
        }
    }
}
