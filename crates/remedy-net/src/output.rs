//! 결과 폴더 · 실행 번호 · 결과 파일 — `url` · `kex` · `image` · `container` 가 함께 쓴다. kex 의 목록 파일(`@경로`)
//! 읽기도 여기 있다.
//!
//! 결과 폴더는 약관과 입력 검사를 지난 뒤에만 만든다 — 점검하지 않은 실행은 폴더를 남기지 않는다. 결과 파일은
//! 덮어쓰지 않고(같은 이름이 있으면 실패), 유닉스에서는 주인만 읽는다(0600).

use crate::text::ascii_safe;
use crate::{clock, Outcome};
use remedy_sdk::i18n::Lang;
use serde::Serialize;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::SystemTime;

/// 결과 폴더의 기본값 — 스캐너와 같다.
pub(crate) const DEFAULT_OUT_DIR: &str = "results";

/// 결과 파일의 상한 — 넘으면 쓰지 않고 처리 실패로 끝낸다.
const MAX_REPORT_BYTES: usize = 16 << 20;

/// 목록 파일의 상한 — 이만큼 + 1 바이트만 읽고, 넘으면 거절한다.
const MAX_LIST_BYTES: u64 = 1 << 20;

/// 목록 파일 한 줄의 상한 — `--ask` 의 한 줄과 같다.
const MAX_LIST_LINE: usize = 2048;

/// 이 기계의 경로만 — 네트워크 경로와 제어 문자는 받지 않는다. 머리의 `\\` · `//` 에 더해, Windows 가 첫 성분을
/// 드라이브(`C:`) 밖의 머리로 읽는 것(UNC · `\\?\` · `\\.\` — 빗금과 역슬래시가 섞인 `/\서버\공유` 도 UNC 다)을
/// 거절한다(코어 1.34.0 — 문자열 머리만 보던 검사가 섞인 머리를 지나쳤다).
pub(crate) fn local_path(value: String, lang: Lang) -> Result<String, String> {
    if value.chars().any(char::is_control)
        || value.starts_with("\\\\")
        || value.starts_with("//")
        || foreign_prefix(&value)
    {
        return Err(lang
            .t(
                "이 기계의 경로를 적으십시오(네트워크 경로는 받지 않습니다).",
                "give a local path (network paths are not accepted).",
            )
            .to_string());
    }
    Ok(value)
}

/// 첫 성분이 드라이브가 아닌 머리인가 — 머리는 Windows 에만 있다(유닉스의 경로는 늘 거짓).
fn foreign_prefix(value: &str) -> bool {
    match Path::new(value).components().next() {
        Some(Component::Prefix(p)) => !matches!(p.kind(), Prefix::Disk(_)),
        _ => false,
    }
}

/// 목록 파일(`@` 뒤의 경로)을 읽어 (줄 번호, 줄)을 돌려준다 — 한 줄에 하나. '#' 뒤는 주석이고, 빈 줄과 앞뒤 공백은
/// 건너뛴다. UTF-8(BOM 은 받는다)과 CRLF · LF 를 받고, UTF-16 은 이름을 대며 거절한다. 끌어다 놓은 경로의 앞뒤
/// 따옴표는 벗긴다. 정규 파일만 연다 — 열기 전과 연 뒤 둘 다 정규 파일이어야 한다(FIFO · 장치 · `CON` 은 거절).
/// 거절 문장은 경로와 줄의 글을 되풀이하지 않는다(줄 번호만).
pub(crate) fn read_list(raw: &str, lang: Lang) -> Result<Vec<(usize, String)>, String> {
    let path = unquote(raw.trim());
    if path.is_empty() {
        return Err(lang
            .t(
                "@ 뒤에 목록 파일의 경로를 적으십시오.",
                "give the list file's path after @.",
            )
            .to_string());
    }
    let path = local_path(path.to_string(), lang)?;
    let bytes = read_regular(Path::new(&path), lang)?;
    list_lines(&bytes, lang)
}

/// 끌어다 놓은 경로가 두르는 따옴표 한 쌍(`"…"` · `'…'`)을 벗긴다.
fn unquote(s: &str) -> &str {
    for q in ['"', '\''] {
        if let Some(inner) = s.strip_prefix(q).and_then(|r| r.strip_suffix(q)) {
            return inner;
        }
    }
    s
}

fn read_regular(path: &Path, lang: Lang) -> Result<Vec<u8>, String> {
    let unreadable = || {
        lang.t(
            "목록 파일을 열지 못했습니다 — 경로와 읽기 권한을 확인하십시오.",
            "could not open the list file — check the path and read permission.",
        )
        .to_string()
    };
    let not_file = || {
        lang.t(
            "목록 파일은 일반 파일이어야 합니다.",
            "the list file must be a regular file.",
        )
        .to_string()
    };
    let before = std::fs::metadata(path).map_err(|_| unreadable())?;
    if !before.is_file() {
        return Err(not_file());
    }
    let file = std::fs::File::open(path).map_err(|_| unreadable())?;
    let after = file.metadata().map_err(|_| unreadable())?;
    if !after.is_file() {
        return Err(not_file());
    }
    let mut bytes = Vec::new();
    file.take(MAX_LIST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unreadable())?;
    if bytes.len() as u64 > MAX_LIST_BYTES {
        return Err(lang
            .t(
                "목록 파일은 1 MiB 까지 받습니다.",
                "the list file can be at most 1 MiB.",
            )
            .to_string());
    }
    Ok(bytes)
}

fn list_lines(bytes: &[u8], lang: Lang) -> Result<Vec<(usize, String)>, String> {
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return Err(lang
            .t(
                "목록 파일이 UTF-16 으로 저장돼 있습니다 — UTF-8 로 다시 저장하십시오.",
                "the list file is saved as UTF-16 — save it again as UTF-8.",
            )
            .to_string());
    }
    let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let mut out = Vec::new();
    for (i, line) in body.split(|&b| b == b'\n').enumerate() {
        let no = i + 1;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.len() > MAX_LIST_LINE {
            return Err(lang.pick(
                format!("목록 파일 {no}번째 줄이 너무 깁니다 — 한 줄은 2,048바이트까지입니다."),
                format!(
                    "line {no} of the list file is too long — a line can be at most 2,048 bytes."
                ),
            ));
        }
        let Ok(text) = std::str::from_utf8(line) else {
            return Err(lang.pick(
                format!("목록 파일 {no}번째 줄이 UTF-8 이 아닙니다 — UTF-8 로 다시 저장하십시오."),
                format!("line {no} of the list file is not UTF-8 — save the file again as UTF-8."),
            ));
        };
        let text = text.split('#').next().unwrap_or_default().trim();
        if !text.is_empty() {
            out.push((no, text.to_string()));
        }
    }
    Ok(out)
}

/// 결과 폴더 — 없으면 만든다. 그 자리에 파일 · 링크가 있으면 쓰지 않는다.
pub(crate) fn prepare_dir(dir: &Path, lang: Lang) -> Result<PathBuf, &'static str> {
    if let Ok(m) = std::fs::symlink_metadata(dir) {
        if m.file_type().is_symlink() || !m.is_dir() {
            return Err(lang.t(
                "결과 폴더 자리에 폴더가 아닌 것(파일 · 링크)이 있습니다.",
                "the result folder path holds something that is not a folder (a file or a link).",
            ));
        }
    }
    std::fs::create_dir_all(dir).map_err(|_| {
        lang.t(
            "결과 폴더를 만들지 못했습니다.",
            "could not create the result folder.",
        )
    })?;
    Ok(dir.to_path_buf())
}

/// `20261110T031000Z-<16자리 16진수>` — 결과 파일 이름에도 들어간다.
pub(crate) fn run_id(started: SystemTime) -> String {
    let mut bytes = [0u8; 8];
    let random = rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut bytes)
        .is_ok();
    let suffix: String = if random {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    } else {
        format!("{:016x}", std::process::id())
    };
    format!("{}-{suffix}", clock::compact(started))
}

/// 결과 파일 `remedy-net-<명령>-<실행 번호>.json` 을 쓴다 — 같은 이름이 있으면 덮지 않는다.
pub(crate) fn save_json<T: Serialize>(
    dir: &Path,
    command: &str,
    run_id: &str,
    report: &T,
) -> std::io::Result<PathBuf> {
    let mut bytes = serde_json::to_vec_pretty(report)?;
    capped(&bytes)?;
    bytes.push(b'\n');
    write_new(dir, &format!("remedy-net-{command}-{run_id}.json"), &bytes)
}

/// 결과 표 `remedy-net-<명령>-<실행 번호>.csv` 를 쓴다 — 결과 파일과 같은 규칙(덮지 않음 · 0600 · 16 MiB).
pub(crate) fn save_csv(
    dir: &Path,
    command: &str,
    run_id: &str,
    bytes: &[u8],
) -> std::io::Result<PathBuf> {
    capped(bytes)?;
    write_new(dir, &format!("remedy-net-{command}-{run_id}.csv"), bytes)
}

fn capped(bytes: &[u8]) -> std::io::Result<()> {
    if bytes.len() > MAX_REPORT_BYTES {
        return Err(std::io::Error::other("결과가 16 MiB 를 넘는다"));
    }
    Ok(())
}

fn write_new(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
    let path = dir.join(name);
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    let mut f = open.open(&path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(path)
}

/// 처리 실패 — 까닭을 표준 오류에 한 줄로 내고 7 로 끝낸다.
pub(crate) fn fail(lang: Lang, why: &str) -> Outcome {
    crate::errln!(
        "{}",
        ascii_safe(lang.pick(format!("오류: {why}"), format!("error: {why}")))
    );
    Outcome::Failed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "remedy-net-output-{name}-{}-{}",
            std::process::id(),
            run_id(SystemTime::now())
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn network_paths_and_control_characters_are_refused() {
        for bad in ["\\\\server\\share", "//server/share", "out\ndir", "a\u{7}"] {
            assert!(local_path(bad.to_string(), Lang::Ko).is_err(), "{bad:?}");
        }
        for good in ["results", "out/dir", "./results", "/tmp/out"] {
            assert_eq!(local_path(good.to_string(), Lang::Ko).as_deref(), Ok(good));
        }
    }

    /// 빗금과 역슬래시가 섞인 머리도 Windows 는 UNC 로 읽는다 — 문자열 머리만 보던 검사가 지나쳤다(코어 1.34.0).
    #[cfg(windows)]
    #[test]
    fn mixed_separator_unc_and_device_prefixes_are_refused_on_windows() {
        for bad in [
            "/\\server\\share\\a.txt",
            "\\/server/share/a.txt",
            "\\\\?\\C:\\x",
            "\\\\?\\UNC\\server\\share",
            "\\\\.\\pipe\\x",
        ] {
            assert!(local_path(bad.to_string(), Lang::Ko).is_err(), "{bad:?}");
        }
        for good in ["C:\\results", "C:results", "results\\out", "\\results"] {
            assert!(local_path(good.to_string(), Lang::Ko).is_ok(), "{good:?}");
        }
    }

    fn list(name: &str, bytes: &[u8]) -> (PathBuf, Result<Vec<(usize, String)>, String>) {
        let dir = scratch(name);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hosts.txt");
        std::fs::write(&path, bytes).unwrap();
        let got = read_list(&path.to_string_lossy(), Lang::Ko);
        (dir, got)
    }

    #[test]
    fn a_list_file_takes_bom_crlf_comments_and_blank_lines() {
        let body = b"\xEF\xBB\xBF# servers\r\n  10.0.0.1  \r\n\r\nssh://10.0.0.2 # db\r\n\t\nwww.example.com";
        let (dir, got) = list("list-ok", body);
        assert_eq!(
            got.unwrap(),
            vec![
                (2, "10.0.0.1".to_string()),
                (4, "ssh://10.0.0.2".to_string()),
                (6, "www.example.com".to_string()),
            ]
        );
        // 끌어다 놓은 경로의 따옴표는 벗긴다.
        let path = dir.join("hosts.txt").to_string_lossy().into_owned();
        for quoted in [
            format!("\"{path}\""),
            format!("'{path}'"),
            format!(" {path} "),
        ] {
            assert_eq!(read_list(&quoted, Lang::Ko).unwrap().len(), 3, "{quoted}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn list_file_refusals_name_only_the_line() {
        let long = format!("10.0.0.1\n{}\n", "a".repeat(2049));
        let cases: [(&str, Vec<u8>, &str); 5] = [
            ("utf16le", b"\xFF\xFE1\x000\x00".to_vec(), "UTF-16"),
            ("utf16be", b"\xFE\xFF\x001\x000".to_vec(), "UTF-16"),
            ("long", long.into_bytes(), "2번째 줄이 너무 깁니다"),
            (
                "bad-utf8",
                b"10.0.0.1\n\xC3MOCK\n".to_vec(),
                "2번째 줄이 UTF-8 이 아닙니다",
            ),
            ("big", vec![b'#'; (1 << 20) + 1], "1 MiB"),
        ];
        for (name, bytes, want) in cases {
            let (dir, got) = list(name, &bytes);
            let e = got.unwrap_err();
            assert!(e.contains(want), "{name}: {e}");
            assert!(
                !e.contains("MOCK") && !e.contains("hosts.txt"),
                "{name}: {e}"
            );
            std::fs::remove_dir_all(&dir).unwrap();
        }
        // 2,048 바이트 줄은 받는다 — 상한은 넘는 줄에만.
        let (dir, got) = list("edge", format!("{}\n", "a".repeat(2048)).as_bytes());
        assert_eq!(got.unwrap().len(), 1);
        // 꼭 1 MiB(주석 줄만)는 받는다 — 상한은 넘는 파일에만.
        let (dir2, got) = list("exact", &b"#\n".repeat(1 << 19));
        assert_eq!(got.unwrap(), Vec::new());
        for d in [dir, dir2] {
            std::fs::remove_dir_all(&d).unwrap();
        }
    }

    #[test]
    fn only_a_regular_local_file_is_read() {
        let dir = scratch("list-kinds");
        std::fs::create_dir_all(&dir).unwrap();
        let folder = dir.to_string_lossy().into_owned();
        let missing = dir.join("MOCK_missing.txt").to_string_lossy().into_owned();
        let mut bad = vec![
            folder,
            missing,
            String::new(),
            "\"\"".to_string(),
            "\\\\server\\share\\hosts.txt".to_string(),
            "//server/share/hosts.txt".to_string(),
        ];
        if cfg!(windows) {
            bad.extend(
                [
                    "CON",
                    "NUL",
                    "CONIN$",
                    "/\\server\\share\\hosts.txt",
                    "\\/server/share/hosts.txt",
                ]
                .map(str::to_string),
            );
        } else {
            bad.push("/dev/zero".to_string());
            bad.push("/dev/null".to_string());
        }
        for raw in &bad {
            let e = read_list(raw, Lang::Ko).unwrap_err();
            assert!(!e.contains("MOCK_") && !e.contains("server"), "{raw}: {e}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// FIFO 는 열기 전에 거절한다 — 열면 쓰는 쪽이 올 때까지 멈춘다.
    #[cfg(unix)]
    #[test]
    fn a_fifo_is_refused_without_blocking() {
        let dir = scratch("list-fifo");
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("hosts.fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo");
        assert!(made.success());
        let (tx, rx) = std::sync::mpsc::channel();
        let path = fifo.to_string_lossy().into_owned();
        std::thread::spawn(move || {
            let _ = tx.send(read_list(&path, Lang::Ko));
        });
        let got = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("FIFO 를 열고 멈췄다");
        assert_eq!(got.unwrap_err(), "목록 파일은 일반 파일이어야 합니다.");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_table_is_written_once_beside_the_report() {
        let dir = scratch("csv");
        std::fs::create_dir_all(&dir).unwrap();
        let path = save_csv(&dir, "kex", "RUN", b"\xEF\xBB\xBFa\r\n").unwrap();
        assert!(path.ends_with("remedy-net-kex-RUN.csv"));
        assert_eq!(std::fs::read(&path).unwrap(), b"\xEF\xBB\xBFa\r\n");
        assert!(save_csv(&dir, "kex", "RUN", b"b").is_err());
        assert!(save_csv(&dir, "kex", "BIG", &vec![b'x'; (16 << 20) + 1]).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_in_the_folder_place_is_refused_and_a_folder_is_made() {
        let base = scratch("dir");
        std::fs::create_dir_all(&base).unwrap();
        let file = base.join("taken");
        std::fs::write(&file, b"x").unwrap();
        assert!(prepare_dir(&file, Lang::Ko).is_err());
        let made = prepare_dir(&base.join("new").join("deeper"), Lang::Ko).unwrap();
        assert!(made.is_dir());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn the_report_is_written_once_and_never_overwritten() {
        let dir = scratch("save");
        std::fs::create_dir_all(&dir).unwrap();
        let path = save_json(&dir, "image", "RUN", &serde_json::json!({"a": 1})).unwrap();
        assert!(path.ends_with("remedy-net-image-RUN.json"));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.ends_with("}\n"), "{text}");
        assert!(save_json(&dir, "image", "RUN", &serde_json::json!({"a": 2})).is_err());
        assert!(std::fs::read_to_string(&path).unwrap().contains("\"a\": 1"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn run_ids_differ_and_start_with_the_time() {
        let t = SystemTime::now();
        let (a, b) = (run_id(t), run_id(t));
        assert_ne!(a, b);
        assert_eq!(a.len(), "20261110T031000Z-0123456789abcdef".len());
        assert!(a.contains('T') && a.contains("Z-"));
    }
}
