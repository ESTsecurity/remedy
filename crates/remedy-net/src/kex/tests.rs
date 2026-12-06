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

/// 칸을 모두 채운 대상 하나 — 결과 표 · 결과 파일 크기 시험이 쓴다. SSH 서버 목록은 상한(64개 · 이름당 64자)까지
/// 채워 대상 하나의 결과가 가장 커지게 한다.
pub(crate) fn full_target(address: &str) -> crate::kex::report::Target {
    use crate::kex::report::{
        AnswerKind, Exchange, NoService, Offer, Origin, Protocol, Target, Verdict,
    };
    let exchange = |offer, answer| Exchange {
        offer,
        answer,
        version: Some("1.3".to_string()),
        group: Some("X25519MLKEM768".to_string()),
        alert: Some(40),
    };
    let long = "서버가 보통의 클라이언트에게 X25519MLKEM768 대신 secp256r1 을 골랐고, 연결 2 의 답으로는 가릴 수 없습니다 — 길게 쓴 까닭입니다.";
    Target {
        id: format!("kex:{}", "f".repeat(64)),
        address: address.to_string(),
        protocol: Protocol::Ssh,
        origin: Origin::Range,
        range: Some("172.16.100.0/24".to_string()),
        no_service: Some(NoService::NoAnswer),
        verdict: Verdict::ReviewRequired,
        reason: long.to_string(),
        support: Some(long.to_string()),
        action: long.to_string(),
        chosen: Some("sntrup761x25519-sha512@openssh.com".to_string()),
        pq_supported: Some(true),
        pq_names: vec!["mlkem768x25519-sha256".to_string(); 4],
        exchanges: vec![
            exchange(Offer::Common, AnswerKind::ServerHello),
            exchange(Offer::PqOnly, AnswerKind::Alert),
        ],
        server_kex: (0..64)
            .map(|i| format!("{i:02}{}", "k".repeat(62)))
            .collect(),
        server_kex_total: 999,
        addresses: vec![
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".to_string(),
            "255.255.255.255".to_string(),
        ],
        answered: false,
        gaps: vec![long.to_string(), long.to_string()],
    }
}

/// 칸을 모두 채운 결과 하나 — 크기 · 저장 차례 시험이 쓴다.
pub(crate) fn report_with(
    run_id: &str,
    targets: Vec<crate::kex::report::Target>,
) -> crate::kex::report::Report {
    use crate::kex::report::{Basis, Consent, Report, Summary, Tool, Usage, Verdict};
    Report {
        schema_version: 1,
        tool: Tool {
            name: "remedy-net".to_string(),
            version: "1.34.0".to_string(),
        },
        command: "kex".to_string(),
        run_id: run_id.to_string(),
        language: "ko".to_string(),
        started_at: "2026-12-06T00:00:00Z".to_string(),
        finished_at: "2026-12-06T00:35:00Z".to_string(),
        consent: Consent {
            terms_version: "2026-12-06.1".to_string(),
            accepted_at: "2026-12-06T00:00:00Z".to_string(),
            via: "prompt".to_string(),
        },
        basis: Basis {
            tls_applied: vec!["X25519MLKEM768".to_string()],
            ssh_applied: vec!["mlkem768x25519-sha256".to_string(); 4],
            ssh_reference: "OpenSSH_10.0p2".to_string(),
            ssh_reference_kex: vec!["mlkem768x25519-sha256".to_string(); 12],
        },
        verdict: Verdict::ReviewRequired,
        exit_code: 6,
        interrupted: true,
        summary: Summary::default(),
        targets,
        usage: Usage {
            connections: 1024,
            stops: vec!["연결 1024회".to_string()],
        },
        limitations: vec!["한계 문장입니다.".repeat(10); 6],
    }
}

/// 결과 파일의 크기 — 대상 512개가 상한(16 MiB)의 절반(8 MiB) 아래인지 잰다(멈출 조건 — 2026-12-06 카드).
mod size {
    use super::{full_target, report_with};

    #[test]
    fn a_report_of_512_targets_stays_under_8_mib() {
        let one = full_target("[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535");
        let one_bytes = serde_json::to_vec_pretty(&one).unwrap().len();
        let report = report_with("20261206T000000Z-0123456789abcdef", vec![one; 512]);
        let all = serde_json::to_vec_pretty(&report).unwrap().len();
        println!("대상 하나 {one_bytes} B · 대상 512개 결과 파일 {all} B");
        assert!(all < 8 << 20, "{all} B");
        assert!(one_bytes * 512 < 8 << 20);
    }
}

/// 저장 차례 — 결과 표를 먼저, 결과 파일을 나중에 쓴다. 결과 파일이 남은 실행은 그 파일의 종료 코드가 프로세스의
/// 종료 코드이고(쓰기 실패의 7 은 결과 파일이 없다는 뜻), 결과 파일을 쓰지 못하면 결과 표도 남지 않는다.
mod save_order {
    use super::{full_target, report_with};
    use crate::kex::Run;
    use remedy_sdk::i18n::Lang;
    use std::path::{Path, PathBuf};
    use std::time::SystemTime;

    const ID: &str = "20261206T000000Z-00000000000000aa";

    fn run(dir: &Path) -> Run {
        Run {
            via: crate::consent::Via::Flag,
            accepted_at: SystemTime::now(),
            started: SystemTime::now(),
            dir: dir.to_path_buf(),
            lang: Lang::Ko,
        }
    }

    fn fresh(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("remedy-net-kex-save-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    /// 둘 다 쓰면 화면은 결과 파일 → 결과 표 → 공유 주의 차례다.
    #[test]
    fn both_files_are_written_and_shown_in_order() {
        let dir = fresh("ok");
        let report = report_with(ID, vec![full_target("10.0.0.1:443")]);
        let mut out = Vec::new();
        run(&dir).save(&report, &mut out).unwrap();
        let screen = String::from_utf8(out).unwrap();
        let (json, table) = (screen.find("결과 파일: "), screen.find("결과 표: "));
        assert!(json.is_some() && json < table, "{screen}");
        assert_eq!(
            names(&dir),
            [
                format!("remedy-net-kex-{ID}.csv"),
                format!("remedy-net-kex-{ID}.json")
            ]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 결과 파일 자리를 폴더가 차지해 쓰지 못하면 — 실패이고, 먼저 쓴 결과 표도 지워 아무 파일도 남지 않는다.
    #[test]
    fn a_report_that_cannot_be_written_leaves_no_table() {
        let dir = fresh("json");
        let taken = dir.join(format!("remedy-net-kex-{ID}.json"));
        std::fs::create_dir_all(&taken).unwrap();
        let report = report_with(ID, vec![full_target("10.0.0.1:443")]);
        let mut out = Vec::new();
        let why = run(&dir).save(&report, &mut out).unwrap_err();
        assert_eq!(why, "결과 파일을 쓰지 못했습니다.");
        assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
        assert_eq!(
            names(&dir),
            [format!("remedy-net-kex-{ID}.json")],
            "결과 표가 남았다"
        );
        assert!(taken.is_dir());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 결과 표를 쓰지 못하면 결과 파일을 쓰지 않는다 — 남은 결과 파일이 7 과 다른 종료 코드를 적는 일이 없다.
    #[test]
    fn a_table_that_cannot_be_written_stops_before_the_report() {
        let dir = fresh("csv");
        std::fs::create_dir_all(dir.join(format!("remedy-net-kex-{ID}.csv"))).unwrap();
        let report = report_with(ID, vec![full_target("10.0.0.1:443")]);
        let mut out = Vec::new();
        let why = run(&dir).save(&report, &mut out).unwrap_err();
        assert_eq!(why, "결과 표를 쓰지 못했습니다.");
        assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
        assert!(!dir.join(format!("remedy-net-kex-{ID}.json")).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// 결과 표(CSV) — 수식 주입 막기 · 큰따옴표 · 서비스 없음 빼기.
mod table {
    use super::full_target;
    use crate::kex::report::{csv, Origin, Target};
    use remedy_sdk::i18n::Lang;

    fn text(ts: &[Target], lang: Lang) -> String {
        String::from_utf8(csv(ts, lang)).unwrap()
    }

    /// 표 프로그램이 수식으로 읽는 첫 글자(반각 · 전각 · 탭 · 줄바꿈)면 작은따옴표를 붙인다 — 남이 정하는 키 교환
    /// 이름과 목록의 호스트가 지나는 모든 칸에.
    #[test]
    fn formula_leads_get_a_quote_in_every_cell() {
        let leads = [
            "=cmd|' /C calc'!A0",
            "+1",
            "-1",
            "@x",
            "\tx",
            "\rx",
            "\nx",
            "\u{FF1D}x",
            "\u{FF0B}x",
            "\u{FF0D}x",
            "\u{FF20}x",
        ];
        let ts: Vec<Target> = leads
            .iter()
            .map(|l| {
                let mut t = full_target(&format!("{l}.example:443"));
                t.no_service = None;
                t.chosen = Some(l.to_string());
                t.reason = l.to_string();
                t
            })
            .collect();
        let out = text(&ts, Lang::Ko);
        for l in leads {
            assert!(out.contains(&format!("\"'{l}.example:443\"")), "주소 {l:?}");
            assert_eq!(
                out.matches(&format!("\"'{l}\"")).count(),
                2,
                "이름 · 까닭 {l:?}"
            );
        }
        // 첫 글자가 아니면 그대로다.
        let mut t = full_target("a=b.example:443");
        t.no_service = None;
        t.reason = "그는 \"=1\" 이라고 했습니다.".to_string();
        let out = text(&[t], Lang::Ko);
        assert!(out.contains("\"a=b.example:443\""), "{out}");
        assert!(
            out.contains("\"그는 \"\"=1\"\" 이라고 했습니다.\""),
            "{out}"
        );
    }

    #[test]
    fn no_service_rows_are_left_out_and_sources_are_named() {
        let mut typed = full_target("pq.example:443");
        (typed.no_service, typed.origin, typed.range) = (None, Origin::Typed, None);
        let mut listed = full_target("10.1.1.1:22");
        (listed.no_service, listed.origin, listed.range) = (None, Origin::List, None);
        let mut ranged = full_target("172.16.100.7:22");
        ranged.no_service = None;
        let absent = full_target("172.16.100.8:22");
        let ts = [typed, listed, ranged, absent];
        let out = text(&ts, Lang::Ko);
        assert!(out.starts_with("\u{feff}\"번호\""), "{out}");
        let rows: Vec<&str> = out.split("\r\n").collect();
        assert_eq!(rows.len(), 5, "머리 + 셋 + 끝: {out}");
        assert!(rows[1].starts_with("\"1\",\"pq.example:443\",\"SSH\",\"적은 주소\","));
        assert!(rows[2].starts_with("\"2\",\"10.1.1.1:22\",\"SSH\",\"목록\","));
        assert!(rows[3].starts_with("\"3\",\"172.16.100.7:22\",\"SSH\",\"대역 172.16.100.0/24\","));
        assert!(!out.contains("172.16.100.8"), "서비스 없음을 실었다");
        // 연결한 IP 는 띄어 쓴다.
        assert!(rows[1].ends_with("\"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 255.255.255.255\""));
        let en = text(&ts, Lang::En);
        assert!(en.contains("\"range 172.16.100.0/24\"") && en.contains("\"typed\""));
        assert!(en.contains(",\"yes\","), "{en}");
    }
}

/// 127.0.0.1 의 가짜 TLS · SSH 서버로 실제 소켓을 지나는 탐침.
mod wire {
    use super::sample;
    use crate::kex::hello::{Answer, Offer};
    use crate::kex::input::{Endpoint, Plan};
    use crate::kex::judge::{fault_reason, halt_reason, Why, Wire};
    use crate::kex::names::{SECP256R1, X25519};
    use crate::kex::pace::{Gate, Pacer};
    use crate::kex::probe::{Due, Fault, Net, Probe};
    use crate::kex::report::{render, NoService, Target, Verdict};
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
            range_connect: timeout,
            lang: Lang::Ko,
        };
        scan.run(&endpoints(addresses), &mut |_| {})
    }

    /// 명령줄과 같은 검사 · 펼치기 · 중복 빼기를 지난 대상.
    fn endpoints(addresses: &[&str]) -> Vec<Endpoint> {
        let mut plan = Plan::default();
        for a in addresses {
            plan.add(a, Lang::Ko).unwrap_or_else(|e| panic!("{a}: {e}"));
        }
        plan.targets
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
            Due::whole(Instant::now() + 10 * SECOND),
            &cancel,
            &mut |_| true,
        );
        assert_eq!(r, Err(Fault::Wire(Failure::Cancelled)));
        assert!(start.elapsed() < SECOND, "{:?}", start.elapsed());
    }

    /// 연결 맺기 시한은 전체 시한과 따로 걸린다 — 답하지 않는 주소(문서용 192.0.2.1)에 연결 맺기 300 ms 면 전체
    /// 10초를 기다리지 않는다. 망에 따라 시간 초과가 아니라 곧바로 닿지 않음이 올 수 있어 걸린 시간과 단계만 본다
    /// (포트 9 — 443 을 가로채는 사내 장비가 대신 연결을 받지 않게).
    #[test]
    fn the_connect_deadline_is_separate_from_the_whole_deadline() {
        let net = Net::system();
        let ep = Endpoint::parse("192.0.2.1:9").unwrap();
        let start = Instant::now();
        let mut reached = false;
        let r = net.tls(
            &ep,
            Offer::Common,
            Due {
                by: start + 10 * SECOND,
                connect: start + SHORT,
            },
            &Cancel::default(),
            &mut |_| {
                reached = true;
                true
            },
        );
        assert!(start.elapsed() < 3 * SECOND, "{:?}", start.elapsed());
        assert!(matches!(r, Err(Fault::Wire(_))), "{r:?}");
        assert!(!reached, "연결을 맺지 않았는데 연결 알림이 왔다");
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
            _due: Due,
            _cancel: &Cancel,
            connected: &mut dyn FnMut(IpAddr) -> bool,
        ) -> Result<Answer, Fault> {
            Err(self.fault(ep, connected))
        }

        fn ssh(
            &self,
            ep: &Endpoint,
            _due: Due,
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

    /// 관문이 실행 35분 제한으로 멈췄다 — 같은 서버의 뒤 주소는 서버가 답하지 않았다고 적지 않는다.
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
            Due::whole(Instant::now() + SECOND),
            &Cancel::default(),
            &mut |_| true,
        );
        assert_eq!(r, Ok(Answer::Hello13 { group: 0x11EC }));
    }

    /// 127.0.0.0/30 — .1 은 시험 서버(적용), .2 는 아무도 듣지 않는 루프백 주소(연결 거부)다. 실제 소켓으로
    /// 대역의 닫힌 주소가 서비스 없음(닫힘)이 되는지 본다. Windows 는 거부를 약 2초 뒤에 알려 연결 맺기 시한을 3초로
    /// 둔다(실제 값과 같다).
    #[test]
    fn a_closed_range_address_is_no_service_over_real_sockets() {
        let server = serve(vec![close(sample("TLS_SH13_X25519MLKEM768"))]);
        let port = server.addr.port();
        let far = Instant::now() + 60 * SECOND;
        let pacer = Pacer::with(Duration::ZERO, 100, far, Lang::Ko);
        let cancel = Cancel::default();
        let net = Net::system();
        let scan = Scan {
            probe: &net,
            gate: &pacer,
            cancel: &cancel,
            timeout: 10 * SECOND,
            range_connect: 3 * SECOND,
            lang: Lang::Ko,
        };
        let range = format!("127.0.0.0/30:{port}");
        let out = scan.run(&endpoints(&[&range]), &mut |_| {});
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].verdict, Verdict::Applied, "{:?}", out[0]);
        assert_eq!(out[0].no_service, None);
        // Windows 의 거부는 SYN 재전송 뒤 약 2초라 시한(3초)에 가까운 기계에서는 응답 없음으로 셀 수 있다 — 갈래는
        // 리눅스에서만 단정한다.
        assert!(out[1].no_service.is_some(), "{:?}", out[1]);
        if cfg!(target_os = "linux") {
            assert_eq!(out[1].no_service, Some(NoService::Closed), "{:?}", out[1]);
        }
        assert!(out[1].addresses.is_empty(), "{:?}", out[1]);
        assert_eq!(server.connections(), 1);
    }
}

/// 명령 흐름 — 가짜 탐침을 넣고 `execute` 를 돈다.
mod flow {
    use crate::consent::Answer as Consent;
    use crate::kex::args::Options;
    use crate::kex::hello::{Answer, Offer};
    use crate::kex::input::{Endpoint, Plan};
    use crate::kex::names::{X25519, X25519MLKEM768};
    use crate::kex::probe::{Due, Fault, Probe};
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
    use std::time::Duration;

    /// 대역의 시험 IP — 연결 맺기에서 답이 없다(DROP).
    const DROP: &str = "10.0.0.1";
    /// PQC 를 고르는 TLS · SSH 서버.
    const PQ: &str = "10.0.0.2";
    /// 443 은 닫혔고(RST) 22 는 PQC 를 고르는 SSH.
    const RST: &str = "10.0.0.3";
    /// 연결은 맺지만 답하지 않는다(연결 뒤 읽기 시간 초과).
    const SLOW: &str = "10.0.0.5";
    /// 주소에 닿지 못한다(호스트 없음).
    const GONE: &str = "10.0.0.6";

    /// 이름마다 정해 둔 답을 내는 탐침 — 부른 수를 센다. `hang` 만큼 취소를 보지 않고 막힌다. IP 로 적은 주소 중
    /// 시험 IP 가 아닌 것은 연결 맺기에서 거부(RST)한다.
    struct Fake {
        calls: AtomicUsize,
        hang: Duration,
        /// 부를 때마다 받은 시한 — (호스트, SSH 인가, 시한, 부른 시각).
        dues: std::sync::Mutex<Vec<Called>>,
    }

    type Called = (String, bool, Due, std::time::Instant);

    impl Fake {
        fn note(&self, ep: &Endpoint, ssh: bool, due: Due) {
            let now = std::time::Instant::now();
            self.dues
                .lock()
                .unwrap()
                .push((ep.host.clone(), ssh, due, now));
        }

        /// 연결 맺기 — 연결 단계의 실패는 `connected` 를 부르지 않고 돌아간다(실제 탐침과 같은 표지).
        fn enter(
            &self,
            ep: &Endpoint,
            ssh: bool,
            connected: &mut dyn FnMut(IpAddr) -> bool,
        ) -> Result<(), Fault> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let known = [PQ, SLOW].contains(&ep.host.as_str()) || (ep.host == RST && ssh);
            match ep.host.as_str() {
                DROP => return Err(Fault::Wire(Failure::Timeout)),
                GONE => return Err(Fault::Wire(Failure::Other)),
                _ if ep.ip.is_some() && !known => return Err(Fault::Wire(Failure::Refused)),
                _ => {}
            }
            if !connected(ep.ip.unwrap_or(IpAddr::from([127, 0, 0, 1]))) {
                return Err(Fault::Wire(Failure::Stopped));
            }
            std::thread::sleep(self.hang);
            if ep.host == SLOW {
                return Err(Fault::Wire(Failure::Timeout));
            }
            Ok(())
        }
    }

    impl Probe for Fake {
        fn tls(
            &self,
            ep: &Endpoint,
            offer: Offer,
            due: Due,
            _cancel: &Cancel,
            connected: &mut dyn FnMut(IpAddr) -> bool,
        ) -> Result<Answer, Fault> {
            self.note(ep, false, due);
            self.enter(ep, false, connected)?;
            let hybrid = Ok(Answer::Hello13 {
                group: X25519MLKEM768,
            });
            match (ep.host.as_str(), offer) {
                ("pq.example" | PQ, _) | ("supported.example", Offer::PqOnly) => hybrid,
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
            due: Due,
            _cancel: &Cancel,
            connected: &mut dyn FnMut(IpAddr) -> bool,
        ) -> Result<SshAnswer, Fault> {
            self.note(ep, true, due);
            self.enter(ep, true, connected)?;
            let kex = |names: &[&str]| SshAnswer::KexInit {
                kex: names.iter().map(|s| s.to_string()).collect(),
            };
            match ep.host.as_str() {
                "ssh-pq.example" | PQ | RST => {
                    Ok(kex(&["mlkem768x25519-sha256", "curve25519-sha256"]))
                }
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
        /// 결과 표(CSV)의 바이트.
        table: Option<Vec<u8>>,
        calls: usize,
        folder: bool,
        dues: Vec<Called>,
    }

    impl Ran {
        fn table_text(&self) -> String {
            let bytes = self.table.as_deref().expect("결과 표가 없다");
            String::from_utf8(bytes.to_vec()).unwrap()
        }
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

    /// 명령줄과 같은 검사 · 펼치기를 지난 계획.
    fn plan(addresses: &[&str]) -> Plan {
        let mut p = Plan::default();
        for a in addresses {
            p.add(a, Lang::Ko).unwrap_or_else(|e| panic!("{a}: {e}"));
        }
        p
    }

    fn options(plan: Plan, consent: Option<Consent>, ask: bool) -> Options {
        Options {
            plan,
            consent,
            out_dir: String::new(),
            ask,
        }
    }

    fn run_with(
        addresses: &[&str],
        consent: Consent,
        lang: Lang,
        hang: Duration,
        cancel_after: Option<Duration>,
    ) -> Ran {
        let o = options(plan(addresses), Some(consent), false);
        exec(o, "", lang, hang, cancel_after)
    }

    /// `o` 로 한 번 돈다 — 결과 폴더는 새로 짓고 끝나면 지운다. `typed` 는 표준 입력이다.
    fn exec(
        mut o: Options,
        typed: &str,
        lang: Lang,
        hang: Duration,
        cancel_after: Option<Duration>,
    ) -> Ran {
        let dir = scratch();
        o.out_dir = dir.to_string_lossy().into_owned();
        let fake = Arc::new(Fake {
            calls: AtomicUsize::new(0),
            hang,
            dues: std::sync::Mutex::new(Vec::new()),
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
            range_connect: Duration::from_secs(3),
            cancel,
            arm: false,
        };
        let mut out = Vec::new();
        let outcome = execute(o, lang, w, &mut typed.as_bytes(), &mut out);
        let screen = String::from_utf8(out).unwrap();
        let folder = dir.exists();
        let report = folder.then(|| read_one(&dir, ".json")).flatten();
        let report = report.map(|b| serde_json::from_slice(&b).unwrap());
        let table = folder.then(|| read_one(&dir, ".csv")).flatten();
        let _ = std::fs::remove_dir_all(&dir);
        let saved = report
            .as_ref()
            .map(|j: &serde_json::Value| j.to_string())
            .unwrap_or_default();
        let shown = table
            .as_ref()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();
        for text in [&screen, &saved, &shown] {
            assert!(!text.contains("취약"), "'취약' 을 썼다: {text}");
            assert!(!text.to_lowercase().contains("vulnerab"), "{text}");
        }
        let dues = std::mem::take(&mut *fake.dues.lock().unwrap());
        Ran {
            outcome,
            screen,
            report,
            table,
            calls: fake.calls.load(Ordering::SeqCst),
            folder,
            dues,
        }
    }

    /// 결과 폴더의 `remedy-net-kex-*<끝>` 하나 — 결과 파일 · 결과 표는 실행마다 하나씩이다.
    fn read_one(dir: &std::path::Path, ending: &str) -> Option<Vec<u8>> {
        let files: Vec<PathBuf> = std::fs::read_dir(dir)
            .ok()?
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                let name = p.file_name().unwrap().to_string_lossy().into_owned();
                name.starts_with("remedy-net-kex-") && name.ends_with(ending)
            })
            .collect();
        assert!(files.len() <= 1, "{ending} 파일이 여럿이다: {files:?}");
        Some(std::fs::read(files.first()?).unwrap())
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

    /// 대상 하나 — 결과 파일의 `targets` 에서 주소 · 규약으로.
    fn target<'a>(
        j: &'a serde_json::Value,
        address: &str,
        protocol: &str,
    ) -> &'a serde_json::Value {
        j["targets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["address"] == address && t["protocol"] == protocol)
            .unwrap_or_else(|| panic!("{address} {protocol} 이 없다: {j}"))
    }

    /// 대역의 DROP IP 하나(443 · 22) + 적용 서버 하나 — DROP IP 는 서비스 없음(응답 없음)이고 그 IP 의 SSH 는
    /// 연결하지 않고 서비스 없음으로 센다. 판정은 적용(0)이다.
    #[test]
    fn a_dropped_range_ip_is_no_service_and_its_ssh_is_skipped() {
        let r = run(
            &["10.0.0.0/30", "ssh://10.0.0.0/30"],
            Consent::Yes,
            Lang::Ko,
        );
        assert_eq!(r.outcome, Outcome::Clear, "{}", r.screen);
        assert!(
            r.screen.contains("미적용 항목을 찾지 못했습니다."),
            "{}",
            r.screen
        );
        // TLS .1(시간 초과) · TLS .2 · SSH .2 — SSH .1 은 연결하지 않았다.
        assert_eq!(r.calls, 3, "{}", r.screen);
        let j = r.report.expect("결과 파일이 없다");
        let drop = target(&j, "10.0.0.1:443", "tls");
        assert_eq!(drop["no_service"], "no_answer", "{drop}");
        assert_eq!(drop["origin"], "range");
        assert_eq!(drop["range"], "10.0.0.0/30");
        assert_eq!(drop["exchanges"][0]["answer"], "timeout");
        let skipped = target(&j, "10.0.0.1:22", "ssh");
        assert_eq!(skipped["no_service"], "no_answer", "{skipped}");
        assert_eq!(skipped["exchanges"], serde_json::json!([]));
        assert_eq!(
            skipped["reason"],
            "같은 IP 가 앞선 연결에 답하지 않아 연결하지 않았습니다."
        );
        assert_eq!(target(&j, "10.0.0.2:443", "tls")["verdict"], "applied");
        assert_eq!(
            j["summary"],
            serde_json::json!({"targets": 4, "applied": 2, "not_applied": 0, "review_required": 0,
                "no_service": 2, "closed": 0, "no_answer": 2})
        );
        // 응답 없음이 있으면 한계 문장이 붙는다.
        let limit = "응답하지 않은 대역 주소는 서버가 없거나 방화벽 · 보안 장비가 막았을 수 있어 판정에 넣지 않았습니다.";
        assert!(r.screen.contains(limit), "{}", r.screen);
        assert!(j["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l == limit));
        assert!(
            r.screen
                .contains("대상 4개: 적용 2 · 서비스 없음 2(응답 없음 2)"),
            "{}",
            r.screen
        );
    }

    /// 연결 맺기의 거부(RST)는 서비스 없음(닫힘)이고 IP 를 멈추지 않는다 — 같은 IP 의 SSH 는 연결한다. 닿지 않는
    /// 주소도 닫힘이고, 그 IP 의 다른 대역 대상은 건너뛴다.
    #[test]
    fn a_range_reset_is_closed_and_does_not_stop_the_ip() {
        let r = run(
            &[
                "10.0.0.3/32",
                "ssh://10.0.0.3/32",
                "10.0.0.6/32",
                "ssh://10.0.0.6/32",
            ],
            Consent::Yes,
            Lang::Ko,
        );
        assert_eq!(r.outcome, Outcome::Clear, "{}", r.screen);
        assert_eq!(
            r.calls, 3,
            "RST 뒤 SSH 를 건너뛰었거나 닿지 않은 IP 에 다시 연결했다"
        );
        let j = r.report.expect("결과 파일이 없다");
        assert_eq!(target(&j, "10.0.0.3:443", "tls")["no_service"], "closed");
        assert_eq!(target(&j, "10.0.0.3:22", "ssh")["verdict"], "applied");
        assert_eq!(target(&j, "10.0.0.6:443", "tls")["no_service"], "closed");
        let skipped = target(&j, "10.0.0.6:22", "ssh");
        assert_eq!(skipped["no_service"], "closed", "{skipped}");
        assert!(skipped["reason"].as_str().unwrap().contains("닿지 못해"));
        // 닫힘만 있으면 응답 없음의 한계 문장은 없다.
        assert!(
            !r.screen.contains("응답하지 않은 대역 주소"),
            "{}",
            r.screen
        );
        // 닫힘 셋 — .3 의 TLS(거부) · .6 의 TLS(닿지 않음) · .6 의 SSH(건너뜀).
        assert!(
            r.screen
                .contains("대상 4개: 적용 1 · 서비스 없음 3(닫힘 3)"),
            "{}",
            r.screen
        );
    }

    /// 연결 뒤 읽기 시간 초과는 서비스 없음이 아니다 — 포트가 열린 대역 주소는 지금처럼 확인 필요(6)다.
    #[test]
    fn a_read_timeout_after_connecting_still_needs_review() {
        let r = run(&["10.0.0.5/32"], Consent::Yes, Lang::Ko);
        assert_eq!(r.outcome, Outcome::Review, "{}", r.screen);
        let j = r.report.expect("결과 파일이 없다");
        let t = target(&j, "10.0.0.5:443", "tls");
        assert_eq!(t["no_service"], serde_json::Value::Null, "{t}");
        assert_eq!(t["verdict"], "review_required");
        assert_eq!(t["addresses"], serde_json::json!(["10.0.0.5"]));
    }

    /// 같은 IP 를 직접 적은 대상은 대역의 멈춤에 건너뛰지 않는다 — 적은 대상은 2차 그대로 연결한다.
    #[test]
    fn a_typed_address_on_a_dropped_range_ip_is_still_checked() {
        let r = run(&["10.0.0.1/32", "ssh://10.0.0.1"], Consent::Yes, Lang::Ko);
        assert_eq!(r.calls, 2, "{}", r.screen);
        let j = r.report.expect("결과 파일이 없다");
        let typed = target(&j, "10.0.0.1:22", "ssh");
        assert_eq!(typed["origin"], "typed");
        assert_eq!(typed["no_service"], serde_json::Value::Null);
        // 적은 주소의 연결 단계 시간 초과는 지금처럼 확인 필요다.
        assert_eq!(r.outcome, Outcome::Review, "{}", r.screen);
        assert!(r.screen.contains("다 보지 못해"), "{}", r.screen);
    }

    /// 거꾸로 — IP 를 직접 적은 주소가 연결 맺기에서 답하지 않으면, 그 IP 의 뒤 대역 대상은 연결하지 않고 서비스
    /// 없음(응답 없음)으로 센다. 적은 대상의 판정(6)은 2차 그대로이고, 다른 IP 의 대역 대상은 연결한다.
    #[test]
    fn a_silent_typed_ip_skips_its_later_range_targets() {
        let r = run(&["10.0.0.1", "ssh://10.0.0.0/30"], Consent::Yes, Lang::Ko);
        assert_eq!(r.outcome, Outcome::Review, "{}", r.screen);
        assert_eq!(r.calls, 2, "{}", r.screen);
        let j = r.report.expect("결과 파일이 없다");
        let typed = target(&j, "10.0.0.1:443", "tls");
        assert_eq!(typed["origin"], "typed", "{typed}");
        assert_eq!(typed["no_service"], serde_json::Value::Null, "{typed}");
        assert_eq!(typed["verdict"], "review_required", "{typed}");
        let skipped = target(&j, "10.0.0.1:22", "ssh");
        assert_eq!(skipped["origin"], "range", "{skipped}");
        assert_eq!(skipped["no_service"], "no_answer", "{skipped}");
        assert_eq!(skipped["exchanges"], serde_json::json!([]), "{skipped}");
        assert!(
            skipped["reason"]
                .as_str()
                .unwrap()
                .contains("같은 IP 가 앞선 연결에 답하지 않아"),
            "{skipped}"
        );
        assert_eq!(target(&j, "10.0.0.2:22", "ssh")["verdict"], "applied");
    }

    /// 연결 맺기 3초는 대역에서 펼친 주소에만 걸린다 — 직접 적은 주소 · 목록 주소의 시한은 2차 그대로 연결 하나의
    /// 시한 하나다(정상 경로 불변).
    #[test]
    fn only_range_targets_get_the_short_connect_deadline() {
        let dir = scratch();
        std::fs::create_dir_all(&dir).unwrap();
        let list = dir.join("hosts.txt");
        std::fs::write(&list, "supported.example\n").unwrap();
        let at = format!("@{}", list.display());
        let r = run(
            &["pq.example", at.as_str(), "10.0.0.2/32"],
            Consent::Yes,
            Lang::Ko,
        );
        let _ = std::fs::remove_dir_all(&dir);
        let mut seen = std::collections::BTreeSet::new();
        for (host, _ssh, due, at) in &r.dues {
            seen.insert(host.as_str());
            // Wiring 의 연결 하나 시한은 5초 · 대역 연결 맺기는 3초다.
            let whole = due.by - *at;
            assert!(whole > Duration::from_secs(4), "{host}: {whole:?}");
            if host == PQ {
                let connect = due.connect - *at;
                assert!(
                    connect > Duration::from_millis(2500) && connect <= Duration::from_secs(3),
                    "{host}: {connect:?}"
                );
            } else {
                assert_eq!(
                    due.connect, due.by,
                    "{host}: 적은 · 목록 주소가 짧은 시한을 받았다"
                );
            }
        }
        assert_eq!(
            seen,
            ["pq.example", "supported.example", PQ]
                .into_iter()
                .collect(),
            "{}",
            r.screen
        );
    }

    /// 적은 주소와 대역 둘 다에 든 주소는 적은 쪽이다 — 서비스 없음으로 빼지 않고 6 이다.
    #[test]
    fn the_typed_source_wins_and_keeps_its_verdict() {
        let r = run(&["10.0.0.0/30", "10.0.0.1:443"], Consent::Yes, Lang::Ko);
        assert_eq!(r.outcome, Outcome::Review, "{}", r.screen);
        let j = r.report.expect("결과 파일이 없다");
        assert_eq!(j["targets"].as_array().unwrap().len(), 2);
        let one = target(&j, "10.0.0.1:443", "tls");
        assert_eq!(one["origin"], "typed");
        assert_eq!(one["range"], serde_json::Value::Null);
        assert_eq!(one["no_service"], serde_json::Value::Null);
    }

    /// 모두 서비스 없음이면 판정할 대상이 없다 — 6 과 '다 보지 못해'.
    #[test]
    fn all_no_service_needs_review_with_the_incomplete_line() {
        let r = run(
            &["10.0.0.8/30", "ssh://10.0.0.8/30"],
            Consent::Yes,
            Lang::Ko,
        );
        assert_eq!(r.outcome, Outcome::Review, "{}", r.screen);
        assert!(r.screen.contains("다 보지 못해"), "{}", r.screen);
        let j = r.report.clone().expect("결과 파일이 없다");
        assert_eq!(j["verdict"], "review_required");
        assert_eq!(j["summary"]["no_service"], 4);
        // 서비스 없음도 대상마다 결과 파일에 싣는다(2차 계약) — 결과 표에서만 뺀다.
        assert_eq!(j["targets"].as_array().unwrap().len(), 4);
        let table = r.table_text();
        assert_eq!(
            table.matches("\r\n").count(),
            1,
            "머리 줄만 있어야 한다: {table}"
        );
    }

    /// 명령줄의 대역 · 목록은 약관 앞에 펼친 요약을 낸다 — 주소만 적은 실행은 내지 않는다(2차 화면 그대로).
    #[test]
    fn the_expanded_summary_comes_before_the_terms_only_for_ranges() {
        let r = run(&["10.0.0.0/30"], Consent::Yes, Lang::Ko);
        let (summary, terms) = (
            r.screen.find("펼친 대상").expect("요약이 없다"),
            r.screen.find("이용 조건").unwrap(),
        );
        assert!(summary < terms, "{}", r.screen);
        assert!(r
            .screen
            .contains("대역 10.0.0.0/30 (TLS 443): 2개 · 10.0.0.1 ~ 10.0.0.2"));
        assert!(r.screen.contains("연결 맺기 3초"), "{}", r.screen);
        let typed = run(&["pq.example"], Consent::Yes, Lang::Ko);
        assert!(!typed.screen.contains("펼친 대상"), "{}", typed.screen);
        assert!(!typed.screen.contains("연결 맺기 3초"), "{}", typed.screen);
        assert!(!typed.screen.contains("대상 1개:"), "{}", typed.screen);
        // 약관을 거절하면 연결하지 않는다.
        let no = run(&["10.0.0.0/30"], Consent::No, Lang::Ko);
        assert_eq!(
            (no.outcome, no.calls, no.folder),
            (Outcome::BadInput, 0, false)
        );
    }

    /// `--ask` 에서 대역 · 목록을 받으면 펼친 요약 뒤 [y/n] 을 한 번 더 묻는다 — n 이면 연결이 0 이다.
    #[test]
    fn the_ask_confirms_an_expanded_plan_before_connecting() {
        let ask = |typed: &str| {
            exec(
                options(Plan::default(), None, true),
                typed,
                Lang::Ko,
                Duration::ZERO,
                None,
            )
        };
        let no = ask("y\n10.0.0.0/30\n\nn\n");
        assert_eq!(no.outcome, Outcome::BadInput, "{}", no.screen);
        assert_eq!(no.calls, 0, "확인하지 않았는데 연결했다");
        assert!(!no.folder);
        assert!(no.screen.contains("펼친 대상"), "{}", no.screen);
        assert!(no
            .screen
            .contains("위 대상에 연결해 점검하시겠습니까? [y/n]: "));
        assert!(no.screen.contains("점검을 취소했습니다."));
        // 입력이 닫혀도 확인이 아니다.
        assert_eq!(ask("y\n10.0.0.0/30\n\n").calls, 0);
        let yes = ask("y\n10.0.0.2\nssh://10.0.0.0/30\n\ny\n");
        assert_eq!(yes.outcome, Outcome::Clear, "{}", yes.screen);
        assert_eq!(yes.calls, 3, "{}", yes.screen);
        // 주소만 적은 실행은 더 묻지 않는다 — 메뉴의 누를 줄 차례가 그대로다.
        let typed = ask("y\npq.example\n\n");
        assert_eq!(typed.outcome, Outcome::Clear, "{}", typed.screen);
        assert!(!typed.screen.contains("펼친 대상"), "{}", typed.screen);
        assert_eq!(typed.screen.matches("[y/n]").count(), 1, "{}", typed.screen);
    }

    /// 결과 파일 아래에 결과 표와 공유 주의를 낸다 — 결과 표는 서비스 없음을 빼고 BOM · CRLF 로 쓴다.
    #[test]
    fn the_table_sits_beside_the_report() {
        let r = run(
            &["pq.example", "classic.example", "10.0.0.3/32"],
            Consent::Yes,
            Lang::Ko,
        );
        let lines: Vec<&str> = r.screen.lines().collect();
        let at = lines
            .iter()
            .position(|l| l.starts_with("결과 파일: ") && l.ends_with(".json"))
            .expect("결과 파일 줄");
        assert!(
            lines[at + 1].starts_with("결과 표: ") && lines[at + 1].ends_with(".csv"),
            "{}",
            r.screen
        );
        assert_eq!(
            lines[at + 2],
            "결과 표는 보기용입니다 — 내부 서버 목록이 들어 있으니 공유하기 전에 확인하십시오."
        );
        let bytes = r.table.clone().expect("결과 표가 없다");
        assert!(bytes.starts_with(&[0xEF, 0xBB, 0xBF]));
        let text = r.table_text();
        assert!(text.ends_with("\r\n"));
        assert_eq!(text.matches('\n').count(), text.matches("\r\n").count());
        let rows: Vec<&str> = text.trim_start_matches('\u{feff}').split("\r\n").collect();
        assert_eq!(
            rows[0],
            "\"번호\",\"주소\",\"규약\",\"출처\",\"결과\",\"고른 키 교환\",\"PQC 지원\",\"까닭\",\"할 일\",\"연결한 IP\""
        );
        // 서비스 없음(10.0.0.3:443)은 싣지 않는다 — 머리 + 둘 + 끝의 빈 조각.
        assert_eq!(rows.len(), 4, "{text}");
        assert!(rows[1].starts_with(
            "\"1\",\"pq.example:443\",\"TLS\",\"적은 주소\",\"적용\",\"X25519MLKEM768\",\"예\","
        ));
        assert!(rows[2].contains("\"미적용\""), "{}", rows[2]);
        assert!(!text.contains("10.0.0.3"), "{text}");
        let en = run(&["pq.example"], Consent::Yes, Lang::En);
        assert!(en
            .table_text()
            .contains("\"No.\",\"Address\",\"Protocol\",\"Source\""));
        assert!(en.screen.contains("\nTable: "), "{}", en.screen);
    }

    /// 대상이 20개를 넘으면 화면을 접는다 — 대상마다 한 줄 · 요약 표 · 셈 줄.
    #[test]
    fn more_than_twenty_targets_fold_the_screen() {
        // 10.0.0.0/28 의 TLS 14 + SSH 14 + 이름 하나 = 29. 이 탐침에서 .1 은 응답 없음(SSH 는 건너뜀), .2 는 둘 다 적용,
        // .3 은 TLS 닫힘 · SSH 적용, .5 는 연결 뒤 답이 없어 확인 필요(SSH 는 같은 서버라 건너뛴 확인 필요), .6 은 닿지
        // 않음(SSH 는 건너뜀), 나머지는 닫힘이다.
        let r = run(
            &["10.0.0.0/28", "ssh://10.0.0.0/28", "classic.example"],
            Consent::Yes,
            Lang::Ko,
        );
        assert!(
            r.screen
                .contains("대상이 20개를 넘어 대상마다 한 줄로 적습니다"),
            "{}",
            r.screen
        );
        assert!(
            r.screen
                .contains("[1/29] 10.0.0.1:443 (TLS) 서비스 없음(응답 없음)\n"),
            "{}",
            r.screen
        );
        assert!(
            r.screen.contains("[2/29] 10.0.0.2:443 (TLS) 적용\n"),
            "{}",
            r.screen
        );
        assert!(
            r.screen.contains("[5/29] 10.0.0.5:443 (TLS) 확인 필요\n"),
            "{}",
            r.screen
        );
        assert!(
            !r.screen.contains("  할 일: "),
            "접힌 화면에 덩이가 있다: {}",
            r.screen
        );
        let table = r
            .screen
            .find("살펴볼 대상 — 미적용 · 확인 필요")
            .expect("요약 표");
        let block = &r.screen[table..];
        let block = &block[..block.find("\n\n").expect("표 뒤의 빈 줄")];
        // 미적용이 먼저, 그다음 확인 필요 — 번호는 진행 줄의 번호다.
        let rows: Vec<&str> = block.lines().skip(2).collect();
        assert_eq!(rows.len(), 3, "{block}");
        assert!(
            rows[0].starts_with("  29    classic.example:443"),
            "{block}"
        );
        assert!(
            rows[0].contains("미적용") && rows[0].ends_with("X25519"),
            "{block}"
        );
        assert!(rows[1].starts_with("  5     10.0.0.5:443"), "{block}");
        assert!(rows[2].starts_with("  19    10.0.0.5:22"), "{block}");
        for line in block
            .lines()
            .chain(r.screen.lines().filter(|l| l.starts_with('[')))
        {
            assert!(width(line) <= 80, "80칸을 넘는다: {line}");
        }
        assert!(
            r.screen.contains(
                "대상 29개: 적용 3 · 미적용 1 · 확인 필요 2 · 서비스 없음 23(닫힘 21 · 응답 없음 2)"
            ),
            "{}",
            r.screen
        );
        assert_eq!(r.outcome, Outcome::Vulnerable);
    }

    /// 요약 표는 긴 주소 · 이름도 80칸 안에서 자른다 — ASCII 로 접어도(… → ...).
    #[test]
    fn table_rows_stay_within_80_columns_even_when_folded_to_ascii() {
        use crate::kex::report::table;
        let long = format!("{}.example:443", "a".repeat(200));
        let mut t = super::full_target(&long);
        t.no_service = None;
        t.verdict = Verdict::NotApplied;
        t.chosen = Some(format!("={}", "k".repeat(100)));
        let ts = vec![t; 45];
        for lang in [Lang::Ko, Lang::En] {
            let s = table(&ts, lang);
            let folded = remedy_sdk::i18n::ascii_fold(&s).into_owned();
            for line in s.lines().chain(folded.lines()) {
                assert!(width(line) <= 80, "{}칸: {line}", width(line));
            }
            // 40줄까지 — 나머지는 결과 표에 있다고 한 줄.
            assert_eq!(s.lines().count(), 2 + 40 + 1, "{s}");
        }
    }

    /// 중단된 접힌 실행도 화면이 짧다 — 손대지 못한 대상은 한 줄로 묶는다.
    #[test]
    fn an_interrupted_folded_run_stays_short() {
        let addresses: Vec<String> = (0..30).map(|i| format!("h{i}.example")).collect();
        let refs: Vec<&str> = addresses.iter().map(String::as_str).collect();
        let r = run_with(
            &refs,
            Consent::Yes,
            Lang::Ko,
            Duration::from_secs(3),
            Some(Duration::from_millis(200)),
        );
        assert_eq!(r.outcome, Outcome::Review, "{}", r.screen);
        let j = r.report.expect("결과 파일이 없다");
        assert_eq!(j["targets"].as_array().unwrap().len(), 30);
        assert!(
            r.screen.contains("/30] 점검하지 못함 — 사용자가 취소해"),
            "{}",
            r.screen
        );
        let lines = r.screen.lines().count();
        // 약관 · 시작 · 진행 몇 줄 · 표(머리 + 30) · 셈 · 한계 · 결과 · 파일 — 대상마다 덩이를 쓰면 120줄을 넘는다.
        assert!(lines < 75, "{lines}줄: {}", r.screen);
        assert!(r.screen.contains("대상 30개: 확인 필요 30"), "{}", r.screen);
    }

    /// 상한은 검사하는 자리가 지킨다 — 넘는 목록이 점검에 오면 말없이 자르지 않고 처리 실패(7)다.
    #[test]
    fn more_than_the_cap_is_a_processing_failure_not_a_silent_cut() {
        let many: Vec<Endpoint> = (0..513)
            .map(|i| Endpoint::parse(&format!("h{i}.example")).unwrap())
            .collect();
        let o = options(Plan::of(many), Some(Consent::Yes), false);
        let r = exec(o, "", Lang::Ko, Duration::ZERO, None);
        assert_eq!(r.outcome, Outcome::Failed);
        assert_eq!(r.calls, 0);
        assert!(r.report.is_none());
    }

    /// 목록 파일은 검사하는 자리에서 한 번만 읽는다 — 그 뒤에 파일이 바뀌어도 대상은 그대로이고, 결과 파일에
    /// 목록 파일의 경로는 없다.
    #[test]
    fn a_list_file_is_read_once_and_its_path_is_not_saved() {
        let dir = scratch();
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("MOCK_hosts.txt");
        std::fs::write(&file, "# 시험\r\npq.example\r\nssh://ssh-pq.example\r\n").unwrap();
        let raw = format!("@{}", file.display());
        let o = options(plan(&[&raw]), Some(Consent::Yes), false);
        std::fs::write(&file, "classic.example\n").unwrap();
        let r = exec(o, "", Lang::Ko, Duration::ZERO, None);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(r.outcome, Outcome::Clear, "{}", r.screen);
        let j = r.report.clone().expect("결과 파일이 없다");
        assert_eq!(target(&j, "pq.example:443", "tls")["origin"], "list");
        assert_eq!(j["targets"].as_array().unwrap().len(), 2);
        assert!(r.screen.contains(
            "목록 1: 2개 · pq.example:443 ~ ssh-pq.example:22 · 공인 주소 0개 · 이름 2개"
        ));
        for text in [j.to_string(), r.table_text()] {
            assert!(!text.contains("MOCK_hosts"), "{text}");
        }
    }

    /// 목록 파일의 한 줄이라도 틀리면 전체를 거절한다 — 오류는 줄 번호만 말하고, 묻기는 같은 번호를 다시 묻는다.
    #[test]
    fn one_bad_line_refuses_the_whole_list() {
        let dir = scratch();
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("hosts.txt");
        let cases: [(&str, &str); 6] = [
            (
                "pq.example\nhttp://MOCK.example\n",
                "목록 파일 2번째 줄: https://, ssh://",
            ),
            (
                "pq.example\n@other.txt\n",
                "목록 파일 2번째 줄: 목록 파일 안에는",
            ),
            (
                "10.0.0.1\nuser@MOCK.example\n",
                "목록 파일 2번째 줄: 계정 이름",
            ),
            ("8.8.8.0/24\n", "목록 파일 1번째 줄: 대역은 IPv4 사설 대역"),
            (
                "10.0.0.0/23\n10.0.2.0/23\n",
                "목록 파일 2번째 줄에서 대상이 512개를 넘었습니다",
            ),
            ("# 비어 있다\n\n", "목록 파일에 점검할 주소가 없습니다."),
        ];
        let raw = format!("@{}", file.display());
        for (body, want) in cases {
            std::fs::write(&file, body).unwrap();
            let mut p = Plan::default();
            let e = p.add(&raw, Lang::Ko).unwrap_err();
            assert!(e.starts_with(want), "{body:?}: {e}");
            assert!(
                !e.contains("MOCK") && !e.contains("8.8.8") && !e.contains("hosts.txt"),
                "{e}"
            );
            assert!(p.is_empty(), "거절한 목록의 줄이 더해졌다");
            // 묻기 — 같은 번호를 다시 묻는다.
            let r = exec(
                options(Plan::default(), None, true),
                &format!("y\n{raw}\n\n"),
                Lang::Ko,
                Duration::ZERO,
                None,
            );
            assert_eq!(r.calls, 0, "{}", r.screen);
            assert_eq!(r.screen.matches("주소 1: ").count(), 2, "{}", r.screen);
            assert!(r.screen.contains(want), "{}", r.screen);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 화면의 표시 폭 — `remedy_report::pad` 와 같은 표(한글 · 한자 · 전각은 두 칸).
    fn width(s: &str) -> usize {
        const WIDE: [(u32, u32); 7] = [
            (0x1100, 0x115F),
            (0x2E80, 0xA4CF),
            (0xAC00, 0xD7A3),
            (0xF900, 0xFAFF),
            (0xFE30, 0xFE4F),
            (0xFF00, 0xFF60),
            (0xFFE0, 0xFFE6),
        ];
        s.chars()
            .map(|c| {
                let u = c as u32;
                if WIDE.iter().any(|&(a, b)| (a..=b).contains(&u)) {
                    2
                } else {
                    1
                }
            })
            .sum()
    }
}

/// 문체 — 화면 · 결과 파일에 나가는 문장이 두 언어에 다 있고, 한국어는 합쇼체로 끝난다.
mod style {
    use crate::kex::args::cacert_refusal;
    use crate::kex::hello::Answer;
    use crate::kex::input::{at_line, list_too_many, long_run, nested, too_many, InputError};
    use crate::kex::judge::{halt_reason, Absent, Gone, Judgement, Why, Wire};
    use crate::kex::names::{SECP256R1, X25519};
    use crate::kex::probe::Fault;
    use crate::kex::report::{NoService, Verdict};
    use crate::kex::scan::{not_allowed_sentence, timeout_sentence};
    use crate::kex::{
        fold_line, log_limitation, no_answer_limitation, share_line, ssh_limitation, start_line,
        stop_reason, tls_limitation,
    };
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
        v.extend(ABSENT.map(|absent| Why::NoService { absent }));
        v
    }

    const ABSENT: [Absent; 5] = [
        Absent::Refused,
        Absent::Unreachable,
        Absent::Silent,
        Absent::Skipped(Gone::Unreachable),
        Absent::Skipped(Gone::Silent),
    ];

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
        add(&mut v, &|l| no_answer_limitation(l).to_string());
        add(&mut v, &|l| log_limitation(l).to_string());
        for e in InputError::ALL {
            add(&mut v, &|l| e.message(l).to_string());
        }
        add(&mut v, &|l| cacert_refusal(l).to_string());
        add(&mut v, &|l| start_line(3, false, l));
        add(&mut v, &|l| start_line(3, true, l));
        add(&mut v, &|l| fold_line(l).to_string());
        add(&mut v, &|l| share_line(l).to_string());
        add(&mut v, &|l| long_run(l).trim_start().to_string());
        add(&mut v, &|l| too_many(l).to_string());
        add(&mut v, &|l| nested(l).to_string());
        add(&mut v, &|l| at_line(3, InputError::Port.message(l), l));
        add(&mut v, &|l| list_too_many(3, l));
        v
    }

    /// 목록 파일 읽기의 거절 문장 — 경로 · 줄의 글을 담지 않고 합쇼체다.
    #[test]
    fn list_file_refusals_are_formal_in_both_languages() {
        let dir = std::env::temp_dir().join(format!("remedy-net-kex-style-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("MOCK_list.txt");
        let bodies: [&[u8]; 4] = [
            b"\xFF\xFE1\x00",
            b"ok\n\xC3\n",
            &[b'a'; 2049],
            &[b'#'; (1 << 20) + 1],
        ];
        let mut seen = 0;
        for body in bodies {
            std::fs::write(&file, body).unwrap();
            for lang in [Lang::Ko, Lang::En] {
                let e = crate::output::read_list(&file.to_string_lossy(), lang).unwrap_err();
                assert!(!e.contains("MOCK_list"), "{e}");
                if lang == Lang::Ko {
                    assert!(e.ends_with("니다.") || e.ends_with("십시오."), "{e}");
                } else {
                    assert!(!e.chars().any(hangul), "{e}");
                }
                seen += 1;
            }
        }
        for raw in ["", "MOCK_missing.txt", "//MOCK/share/a.txt"] {
            for lang in [Lang::Ko, Lang::En] {
                let e = crate::output::read_list(raw, lang).unwrap_err();
                assert!(!e.contains("MOCK"), "{e}");
                seen += 1;
            }
        }
        std::fs::write(&file, b"a").unwrap();
        let folder = dir.to_string_lossy().into_owned();
        let e = crate::output::read_list(&folder, Lang::Ko).unwrap_err();
        assert!(e.ends_with("니다."), "{e}");
        assert_eq!(seen, 14);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 화면의 결과 낱말과 셈 줄 — 두 언어에 다 있고 '취약' 을 쓰지 않는다.
    #[test]
    fn no_service_words_exist_in_both_languages() {
        for k in [NoService::Closed, NoService::NoAnswer] {
            let (ko, en) = (k.word(Lang::Ko), k.word(Lang::En));
            assert!(ko.starts_with("서비스 없음(") && en.starts_with("no service ("));
            assert!(!en.chars().any(hangul), "{en}");
        }
        let s = crate::kex::report::Summary {
            targets: 12,
            applied: 2,
            not_applied: 1,
            review_required: 0,
            no_service: 9,
            closed: 9,
            no_answer: 0,
        };
        assert_eq!(
            s.line(Lang::Ko),
            "대상 12개: 적용 2 · 미적용 1 · 서비스 없음 9(닫힘 9)"
        );
        assert_eq!(
            s.line(Lang::En),
            "12 targets: applied 2 · not applied 1 · no service 9 (closed 9)"
        );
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
