//! `remedy-net kex` 를 실제 바이너리로 — 127.0.0.1 의 가짜 TLS 서버(실제 서버에서 받은 첫 응답 표본)와 닫힌 포트.
//!
//! 언어는 한국어, 기호는 UTF-8 로 고정한다(`REMEDY_LANG=ko` · `REMEDY_ASCII=0` — 기계의 로케일에 기대지 않게).
//! kex 는 기준 폴더를 읽지 않으므로 서명한 기준 폴더 없이 띄운다.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

const SAMPLES: &str = include_str!("../src/kex/samples.txt");

fn sample(name: &str) -> Vec<u8> {
    let hex = SAMPLES
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix('='))
        .unwrap_or_else(|| panic!("표본 {name} 이 없다"));
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("16진이 아니다"))
        .collect()
}

/// X25519MLKEM768 을 고르는 TLS 서버 — ClientHello 의 session_id 를 표본에 넣어 돌려준다.
fn hybrid_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || answer(stream));
        }
    });
    addr
}

fn answer(mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut hello = Vec::new();
    let mut chunk = [0u8; 4096];
    while hello.len() < 5 || hello.len() < 5 + usize::from(u16::from_be_bytes([hello[3], hello[4]]))
    {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => hello.extend_from_slice(&chunk[..n]),
        }
    }
    let mut reply = sample("TLS_SH13_X25519MLKEM768");
    reply[44..76].copy_from_slice(&hello[44..76]);
    let _ = stream.write_all(&reply);
    // 클라이언트가 닫을 때까지 — 먼저 닫아 RST 로 답을 잃지 않게.
    let _ = stream.read(&mut chunk);
}

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("kex-e2e-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn kex(args: &[&str], stdin: &str) -> Output {
    kex_with(args, stdin, "0")
}

/// `ascii` 는 `REMEDY_ASCII` 의 값이다 — 기호를 접는 화면을 잴 때만 "1".
fn kex_with(args: &[&str], stdin: &str, ascii: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_remedy-net"))
        .arg("kex")
        .args(args)
        .env("REMEDY_LANG", "ko")
        .env("REMEDY_ASCII", ascii)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("remedy-net 을 띄우지 못했다");
    let mut input = child.stdin.take().unwrap();
    // 약관 전에 거절하는 실행(--cacert · 잘못된 주소)은 입력을 읽지 않고 끝나 파이프가 먼저 닫힐 수 있다 — 그 실행은 종료
    // 코드와 출력으로 본다(2026-12-05 리눅스 CI 의 BrokenPipe). 그 밖의 쓰기 오류는 실패다.
    if let Err(e) = input.write_all(stdin.as_bytes()) {
        assert_eq!(
            e.kind(),
            std::io::ErrorKind::BrokenPipe,
            "표준 입력에 쓰지 못했다: {e}"
        );
    }
    drop(input);
    child.wait_with_output().unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn reports(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    let name = p.file_name().unwrap().to_string_lossy().into_owned();
                    name.starts_with("remedy-net-kex-") && name.ends_with(".json")
                })
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn a_hybrid_tls_server_exits_0_and_writes_the_report() {
    let addr = hybrid_server();
    let dir = scratch("hybrid");
    let out_dir = dir.to_string_lossy().into_owned();
    let o = kex(
        &[
            "--url",
            &addr.to_string(),
            "--consent",
            "y",
            "--out-dir",
            &out_dir,
        ],
        "",
    );
    let t = text(&o);
    assert_eq!(o.status.code(), Some(0), "{t}");
    assert!(
        t.contains("서버가 키 교환에 X25519MLKEM768 을 골랐습니다."),
        "{t}"
    );
    assert!(t.contains("미적용 항목을 찾지 못했습니다."), "{t}");
    let files = reports(&dir);
    assert_eq!(files.len(), 1, "{files:?}");
    let j: serde_json::Value = serde_json::from_slice(&std::fs::read(&files[0]).unwrap()).unwrap();
    assert_eq!(j["verdict"], "applied");
    assert_eq!(j["exit_code"], 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ask_reads_addresses_from_standard_input() {
    let addr = hybrid_server();
    let dir = scratch("ask");
    let out_dir = dir.to_string_lossy().into_owned();
    let o = kex(
        &["--ask", "--consent", "y", "--out-dir", &out_dir],
        &format!("{addr}\n\n"),
    );
    let t = text(&o);
    assert_eq!(o.status.code(), Some(0), "{t}");
    assert!(t.contains("[1/1]"), "{t}");
    assert_eq!(reports(&dir).len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// ASCII 모드(`REMEDY_ASCII=1`)면 주소를 묻는 화면의 묻는 글 · 예시 · 거절 문장도 기호를 접는다 — 화면 어디에도
/// '—' · '·' 가 없다. 1.34.0 까지는 이 고리만 접지 않아 그 기호가 UTF-8 바이트 그대로 나갔다.
#[test]
fn ask_folds_symbols_in_ascii_mode() {
    let dir = scratch("ask-ascii");
    let out_dir = dir.to_string_lossy().into_owned();
    // 공인 대역은 거절 문장(— · 가 든)을 말하고 같은 번호를 다시 묻는다 — 빈 줄로 끝나 받은 주소가 없으니 4 다.
    let o = kex_with(
        &["--ask", "--consent", "y", "--out-dir", &out_dir],
        "8.8.8.0/24\n\n",
        "1",
    );
    let t = text(&o);
    assert_eq!(o.status.code(), Some(4), "{t}");
    assert!(t.contains("127/8 안만 펼칩니다"), "거절 문장이 없다: {t}");
    assert!(
        !t.contains('—') && !t.contains('·'),
        "접히지 않은 기호: {t}"
    );
    // 예시 줄과 거절 문장의 기호가 접혔다.
    assert!(
        t.contains("ssh://호스트[:포트] 로 적습니다 - 예: www.example.com | ssh://192.0.2.10"),
        "{t}"
    );
    assert!(t.contains("(10/8 | 172.16/12 | 192.168/16)"), "{t}");
    assert_eq!(t.matches("주소 1: ").count(), 2, "{t}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cacert_and_bad_addresses_stop_before_the_terms() {
    let dir = scratch("refused");
    let out_dir = dir.to_string_lossy().into_owned();
    let missing = dir.with_extension("MOCK_missing.txt");
    let missing = format!("@{}", missing.display());
    for args in [
        &["127.0.0.1:1", "--cacert", "ca.pem"][..],
        &["http://www.example.com"][..],
        &["ssh://MOCK_USER@192.0.2.1"][..],
        // 대역 · 목록 파일도 약관 전에 거절한다 — 큰 대역은 펼치지 않는다.
        &["10.0.0.0/8"][..],
        &["8.8.8.0/24"][..],
        &["10.0.0.0/30:9100"][..],
        &[missing.as_str()][..],
    ] {
        let mut all = args.to_vec();
        all.extend(["--out-dir", &out_dir]);
        let o = kex(&all, "y\n");
        let t = text(&o);
        assert_eq!(o.status.code(), Some(4), "{args:?}: {t}");
        assert!(t.contains("입력 오류"), "{args:?}: {t}");
        assert!(!t.contains("이용 조건"), "{args:?}: 거절 전에 약관을 냈다");
        assert!(
            !t.contains("MOCK_USER"),
            "{args:?}: 거절 문장이 입력을 되풀이했다"
        );
        assert!(!dir.exists(), "{args:?}: 결과 폴더가 생겼다");
    }
}

/// 결과 표 — `remedy-net-kex-*.csv`.
fn tables(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    let name = p.file_name().unwrap().to_string_lossy().into_owned();
                    name.starts_with("remedy-net-kex-") && name.ends_with(".csv")
                })
                .collect()
        })
        .unwrap_or_default()
}

fn report(dir: &Path) -> serde_json::Value {
    let files = reports(dir);
    assert_eq!(files.len(), 1, "{files:?}");
    serde_json::from_slice(&std::fs::read(&files[0]).unwrap()).unwrap()
}

/// `--url "@a.txt"` 와 `--url=@a.txt` 는 같은 목록을 읽는다 — 결과 파일에 목록 파일의 경로는 없다.
#[test]
fn a_list_file_reads_the_same_with_both_option_forms() {
    let addr = hybrid_server();
    let dir = scratch("list");
    std::fs::create_dir_all(&dir).unwrap();
    let list = dir.join("MOCK_hosts.txt");
    std::fs::write(&list, format!("\u{feff}# 시험\r\n{addr}\r\n")).unwrap();
    let mut verdicts = Vec::new();
    for (i, form) in ["split", "joined"].into_iter().enumerate() {
        let out = dir.join(format!("out-{i}"));
        let out_dir = out.to_string_lossy().into_owned();
        let at = format!("@{}", list.display());
        let joined = format!("--url={at}");
        let args: Vec<&str> = match form {
            "split" => vec!["--url", &at, "--consent", "y", "--out-dir", &out_dir],
            _ => vec![&joined, "--consent", "y", "--out-dir", &out_dir],
        };
        let o = kex(&args, "");
        let t = text(&o);
        assert_eq!(o.status.code(), Some(0), "{form}: {t}");
        assert!(t.contains("펼친 대상"), "{form}: {t}");
        assert!(t.contains("목록 1: 1개"), "{form}: {t}");
        assert!(!t.contains("MOCK_hosts"), "{form}: 화면에 목록 경로");
        let j = report(&out);
        assert!(
            !j.to_string().contains("MOCK_hosts"),
            "{form}: 결과 파일에 목록 경로"
        );
        assert_eq!(j["targets"][0]["origin"], "list");
        assert_eq!(tables(&out).len(), 1, "{form}");
        verdicts.push((j["verdict"].clone(), j["targets"][0]["address"].clone()));
    }
    assert_eq!(verdicts[0], verdicts[1]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// 127.0.0.0/30 — .1 은 시험 서버(적용), .2 는 닫힌 루프백 주소다. 닫힌 대역 주소는 서비스 없음이라 판정에 들지
/// 않는다(종료 0). 결과 표는 서비스 없음을 빼고 BOM 으로 쓴다.
#[test]
fn a_range_with_a_closed_address_exits_0_and_writes_the_table() {
    let addr = hybrid_server();
    let dir = scratch("range");
    let out_dir = dir.to_string_lossy().into_owned();
    let range = format!("127.0.0.0/30:{}", addr.port());
    let o = kex(&[&range, "--consent", "y", "--out-dir", &out_dir], "");
    let t = text(&o);
    assert_eq!(o.status.code(), Some(0), "{t}");
    assert!(
        t.find("펼친 대상").unwrap() < t.find("이용 조건").unwrap(),
        "{t}"
    );
    assert!(t.contains("미적용 항목을 찾지 못했습니다."), "{t}");
    assert!(t.contains("대상 2개: 적용 1 · 서비스 없음 1("), "{t}");
    assert!(t.contains("결과 표: "), "{t}");
    let j = report(&dir);
    assert_eq!(j["summary"]["applied"], 1);
    assert_eq!(j["summary"]["no_service"], 1);
    assert_eq!(j["targets"][1]["origin"], "range");
    assert_eq!(j["targets"][1]["range"], "127.0.0.0/30");
    let csv = std::fs::read(&tables(&dir)[0]).unwrap();
    assert!(csv.starts_with(&[0xEF, 0xBB, 0xBF]));
    let csv = String::from_utf8(csv).unwrap();
    assert_eq!(csv.matches("\r\n").count(), 2, "머리 + 적용 하나: {csv}");
    assert!(!csv.contains("127.0.0.2"), "{csv}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_closed_port_exits_6_with_the_incomplete_line() {
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let dir = scratch("closed");
    let out_dir = dir.to_string_lossy().into_owned();
    let o = kex(
        &[
            &format!("127.0.0.1:{port}"),
            "--consent",
            "y",
            "--out-dir",
            &out_dir,
        ],
        "",
    );
    let t = text(&o);
    assert_eq!(o.status.code(), Some(6), "{t}");
    assert!(t.contains("다 보지 못해"), "{t}");
    assert_eq!(reports(&dir).len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}
