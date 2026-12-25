//! 표준 라이브러리로 되는 읽기. **플랫폼 백엔드 둘이 함께 쓴다.**
//!
//! # 왜 공통으로 두는가
//!
//! 디렉터리 순회·본문 읽기·시각 변환·`%NAME%` 전개는 Windows 와 Linux 가 똑같다.
//! 다른 것은 **경로 하나**뿐이다 — Windows 는 WOW64 때문에 접근용 경로와 기록용
//! 경로가 갈리고, Linux 는 둘이 같다.
//!
//! 복사해 두면 갈라진다. 그리고 그 갈라짐은 **보이지 않는다** — Windows 에서
//! 개발하면 Linux 쪽 순회는 아무도 눈으로 보지 않고, 순회 순서나 상한 처리가
//! 어긋나도 스냅샷이 조금 다를 뿐 실패하지 않는다. 그런 차이는 오탐 게이트를
//! 통과한 뒤에 드러난다 (설계-09 P12).
//!
//! # 여기에 파괴 동작을 두지 않는다
//!
//! `read.rs` 와 같은 규칙이다. 이 파일은 읽기만 하고, 쓰기는 `write.rs` 의
//! 경계를 지난다.

use crate::read::{FsEntry, RawProcess, WalkResult};
use crate::PlatformError;
use remedy_sdk::normalize;

/// 경로를 두 가지로 본다. **접근할 때 여는 경로**와 **스냅샷에 적는 경로**다.
///
/// Windows 32비트 프로세스는 `System32` 를 열면 OS 가 `SysWOW64` 로 바꿔치므로
/// `Sysnative` 로 열어야 하는데, 룰이 적는 경로는 언제나 `System32` 다. 그
/// 갈라짐을 순회 코드가 알 필요는 없고 **이 두 함수만 알면 된다.**
pub(crate) trait PathView {
    /// 실제로 열 때 쓸 경로.
    fn for_access(&self, path: &str) -> String;
    /// 스냅샷에 적을 경로.
    fn for_record(&self, accessed: &str) -> String;
}

/// `root` 아래를 재귀로 훑는다.
///
/// # 결정적이어야 한다
///
/// 같은 시스템을 두 번 수집한 스냅샷이 달라지면 diff 가 아무것도 말해 주지
/// 않는다. 그래서 한 디렉터리의 항목을 정렬해 방문하고, 끝에서 전체를 다시
/// 정렬한다.
///
/// # 못 본 것을 없는 것으로 만들지 않는다
///
/// 열지 못한 디렉터리는 **세어서** [`WalkResult::denied`] 로 알린다. 조용히
/// 건너뛰면 비관리자로 돌린 수집이 "예약 작업 없음" 으로 보고되고, 그 스냅샷
/// 위에서 "위협 없음" 이 결론난다.
pub(crate) fn walk(
    view: &impl PathView,
    root: &str,
    limit: usize,
) -> Result<WalkResult, PlatformError> {
    if let Some((dir, pattern)) = normalize::glob_root(root) {
        return walk_glob(view, dir, pattern, limit);
    }
    let mut out = Vec::new();
    let mut truncated = false;
    let mut denied = 0usize;
    let mut denied_paths: Vec<String> = Vec::new();
    // 재귀 대신 명시적 스택. 깊은 트리에서 스택이 터지지 않고, 순서를 통제할 수 있다.
    let mut stack = vec![view.for_access(root)];

    while let Some(dir) = stack.pop() {
        if truncated {
            break;
        }
        let rd = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            // 한 디렉터리 때문에 전체를 잃으면 안 되므로 계속 간다. 다만
            // **세어서 알린다** — 못 본 것을 없는 것으로 보고하면 안 된다.
            Err(_) => {
                denied += 1;
                // **어느 자리였는지 앞의 몇 개는 적는다.** 개수만으로는 회차가
                // 끝난 뒤 원인에 닿을 수 없다 — 그때는 이미 잠금이 풀려 있다
                // (2026-09-14 에 그렇게 놓쳤다).
                if denied_paths.len() < crate::read::DENIED_SAMPLE {
                    denied_paths.push(normalize::nfc(&view.for_record(&dir)));
                }
                continue;
            }
        };
        crate::progress::enter_dir(&dir);
        // 결정성을 위해 한 디렉터리의 항목을 정렬한 뒤 처리한다.
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());

        let mut subdirs = Vec::new();
        for e in entries {
            // `symlink_metadata` 가 아니라 `metadata` 다 — 크기와 시각은 **가리킨
            // 대상의 것**이어야 한다. 링크 여부는 `file_type` 이 따로 말한다.
            let md = match e.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            crate::progress::tick_entry();
            let is_reparse = e.file_type().map(|t| t.is_symlink()).unwrap_or(false);
            let accessed = e.path().to_string_lossy().to_string();
            let entry = FsEntry {
                path: normalize::nfc(&view.for_record(&accessed)),
                is_dir: md.is_dir(),
                is_reparse,
                size: if md.is_dir() { 0 } else { md.len() },
                mtime: rfc3339(md.modified()).unwrap_or_else(|| "1970-01-01T00:00:00Z".into()),
                ctime: rfc3339(md.created()),
                mode: unix_mode(&md),
            };
            if entry.is_dir {
                // 재파스 지점은 따라가지 않는다. 따라가면 같은 파일을 두 번 세거나
                // 순환한다 (설계-02 §4).
                if !is_reparse {
                    subdirs.push(accessed);
                }
            } else {
                if out.len() >= limit {
                    truncated = true;
                    break;
                }
                out.push(entry);
                continue;
            }
            out.push(entry);
        }
        // 스택은 뒤에서 꺼내므로 역순으로 넣어야 사전순으로 방문한다.
        subdirs.reverse();
        stack.extend(subdirs);
    }

    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(WalkResult {
        entries: out,
        truncated,
        denied,
        denied_paths,
    })
}

/// 글롭 뿌리(`…\Temp\*.js`) — 그 폴더 **바로 아래**에서 이름이 맞는 파일만.
///
/// 하위 폴더로 내려가지 않고 폴더는 담지 않는다(`normalize::glob_root`). `TEMP`
/// 하나가 파일 6만 개 · 16 GB 인 기계가 있다(2026-11-08 · 개발 기계 실측) — 재귀로
/// 걸으며 파일마다 읽고 해시하면 검사가 몇십 분이 된다. 바로 아래의 이름 목록만
/// 읽는 것은 그와 견줄 수 없이 싸다.
///
/// 폴더가 **없으면** 빈 결과다(못 본 것이 아니다). 있는데 열리지 않으면 `denied` 로
/// 센다 — 재귀 걷기와 같은 규칙이다.
///
/// 폴더 칸이 드라이브 뿌리(`E:\*.lnk` 를 나눈 `E:`)이면 `E:\` 를 연다(`normalize::glob_dir_to_open` — 뿌리가
/// 있는지 묻는 쪽도 그것을 지난다). Windows 에서 `E:` 는 그 드라이브의 **지금 폴더**라, 그대로 열던 동안에는
/// 뿌리가 아닌 곳을 걷고 `E:x.lnk` 처럼 구분자 없는 경로를 담았다.
fn walk_glob(
    view: &impl PathView,
    dir: &str,
    pattern: &str,
    limit: usize,
) -> Result<WalkResult, PlatformError> {
    let platform = if cfg!(windows) {
        remedy_sdk::catalog::Platform::Windows
    } else {
        remedy_sdk::catalog::Platform::Linux
    };
    let want = normalize::for_compare(pattern, platform);
    let mut out = Vec::new();
    let mut truncated = false;
    let mut denied = 0usize;
    let mut denied_paths: Vec<String> = Vec::new();
    let access = view.for_access(&normalize::glob_dir_to_open(dir, platform));
    match std::fs::read_dir(&access) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            denied = 1;
            denied_paths.push(normalize::nfc(&view.for_record(&access)));
        }
        Ok(rd) => {
            crate::progress::enter_dir(&access);
            let mut entries: Vec<_> = rd.flatten().collect();
            entries.sort_by_key(|e| e.file_name());
            for e in entries {
                crate::progress::tick_entry();
                let name = e.file_name().to_string_lossy().to_string();
                if !normalize::name_matches(&normalize::for_compare(&name, platform), &want) {
                    continue;
                }
                let md = match e.metadata() {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                if md.is_dir() {
                    continue;
                }
                if out.len() >= limit {
                    truncated = true;
                    break;
                }
                let accessed = e.path().to_string_lossy().to_string();
                out.push(FsEntry {
                    path: normalize::nfc(&view.for_record(&accessed)),
                    is_dir: false,
                    is_reparse: e.file_type().map(|t| t.is_symlink()).unwrap_or(false),
                    size: md.len(),
                    mtime: rfc3339(md.modified()).unwrap_or_else(|| "1970-01-01T00:00:00Z".into()),
                    ctime: rfc3339(md.created()),
                    mode: unix_mode(&md),
                });
            }
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(WalkResult {
        entries: out,
        truncated,
        denied,
        denied_paths,
    })
}

/// [`FsRead::walk_files`](crate::read::FsRead::walk_files) 의 실제 구현 — 이름이 맞는 파일만 담는다(코어 1.11.0).
///
/// # 왜 [`walk`] 로 걸러서는 안 되는가
///
/// `walk` 는 폴더와 파일을 **전부** 담고 상한도 그 전부로 센다. 디스크 전체에서 jar 만 찾는 점검이 그 길을
/// 타면 파일 50만 개에서 잘려 끝까지 못 보고, 수백만 항목을 메모리에 든다. 여기서는 **이름을 먼저** 보고
/// (파일 정보를 묻기 전에) 맞는 것만 담고 센다 — 맞지 않는 파일은 `stat` 도 하지 않는다.
///
/// # 한 장치 안에서
///
/// `one_device` 면 뿌리와 다른 장치로 넘어가지 않는다 — 리눅스 `/` 아래의 `/proc` · `/sys` · `/dev` 와, 따로
/// 뿌리가 된 디스크(`/home`)를 여기서 걷지 않는다. Windows 의 다른 볼륨은 재파스 지점이라 원래 넘어가지
/// 않으므로 장치를 묻지 않는다.
///
/// 순서 · 거부 세기 · 링크를 따라가지 않는 규칙은 `walk` 와 같다.
pub(crate) fn walk_files(
    view: &impl PathView,
    root: &str,
    limit: usize,
    names: &[String],
    one_device: bool,
) -> Result<WalkResult, PlatformError> {
    let wanted = |name: &str| names.is_empty() || normalize::name_in(names, name);
    if let Some((dir, pattern)) = normalize::glob_root(root) {
        let mut w = walk_glob(view, dir, pattern, limit)?;
        w.entries.retain(|e| wanted(normalize::leaf_name(&e.path)));
        return Ok(w);
    }
    let mut out = Vec::new();
    let mut truncated = false;
    let mut denied = 0usize;
    let mut denied_paths: Vec<String> = Vec::new();
    let top = view.for_access(root);
    let device = if one_device { device_of(&top) } else { None };
    let mut stack = vec![top];

    while let Some(dir) = stack.pop() {
        if truncated {
            break;
        }
        let rd = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => {
                denied += 1;
                if denied_paths.len() < crate::read::DENIED_SAMPLE {
                    denied_paths.push(normalize::nfc(&view.for_record(&dir)));
                }
                continue;
            }
        };
        crate::progress::enter_dir(&dir);
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        let mut subdirs = Vec::new();
        for e in entries {
            crate::progress::tick_entry();
            // `file_type` 은 링크를 따라가지 않는다 — 폴더 링크는 `is_dir` 가 아니라 내려가지 않는다(`walk` 와 같다).
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                let accessed = e.path().to_string_lossy().to_string();
                if device.is_some() && device_of(&accessed) != device {
                    continue; // 다른 마운트
                }
                subdirs.push(accessed);
                continue;
            }
            if !wanted(&e.file_name().to_string_lossy()) {
                continue;
            }
            let md = match e.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            if md.is_dir() {
                continue; // 폴더를 가리키는 링크
            }
            if out.len() >= limit {
                truncated = true;
                break;
            }
            let accessed = e.path().to_string_lossy().to_string();
            out.push(FsEntry {
                path: normalize::nfc(&view.for_record(&accessed)),
                is_dir: false,
                is_reparse: ft.is_symlink(),
                size: md.len(),
                mtime: rfc3339(md.modified()).unwrap_or_else(|| "1970-01-01T00:00:00Z".into()),
                ctime: rfc3339(md.created()),
                mode: unix_mode(&md),
            });
        }
        subdirs.reverse();
        stack.extend(subdirs);
    }

    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(WalkResult {
        entries: out,
        truncated,
        denied,
        denied_paths,
    })
}

/// [`FsRead::subdirs`](crate::read::FsRead::subdirs) 의 실제 구현 — `dir` **바로 아래의 폴더만**(코어 1.27.0).
///
/// `read_dir` 한 번으로 바로 아래만 읽고 `file_type().is_dir()` 인 것만 담는다 — `file_type` 은 링크를 따라가지
/// 않으므로 폴더를 가리키는 링크(Windows 의 접합점도)는 빠진다. 상한은 담은 폴더 수로 센다 — 파일은 세지 않는다.
///
/// 폴더가 **없으면** 빈 결과다(못 본 것이 아니다). 있는데 열리지 않으면 `denied` 로 센다 — [`walk_glob`] 과 같은
/// 규칙이다.
pub(crate) fn subdirs(
    view: &impl PathView,
    dir: &str,
    limit: usize,
) -> Result<WalkResult, PlatformError> {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut denied = 0usize;
    let mut denied_paths: Vec<String> = Vec::new();
    let access = view.for_access(dir);
    match std::fs::read_dir(&access) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            denied = 1;
            denied_paths.push(normalize::nfc(&view.for_record(&access)));
        }
        Ok(rd) => {
            crate::progress::enter_dir(&access);
            let mut entries: Vec<_> = rd.flatten().collect();
            entries.sort_by_key(|e| e.file_name());
            for e in entries {
                crate::progress::tick_entry();
                if !e.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                if out.len() >= limit {
                    truncated = true;
                    break;
                }
                let md = match e.metadata() {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                let accessed = e.path().to_string_lossy().to_string();
                out.push(FsEntry {
                    path: normalize::nfc(&view.for_record(&accessed)),
                    is_dir: true,
                    is_reparse: false,
                    size: 0,
                    mtime: rfc3339(md.modified()).unwrap_or_else(|| "1970-01-01T00:00:00Z".into()),
                    ctime: rfc3339(md.created()),
                    mode: unix_mode(&md),
                });
            }
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(WalkResult {
        entries: out,
        truncated,
        denied,
        denied_paths,
    })
}

/// 이 경로가 놓인 장치 — 링크를 따라가지 않는다.
#[cfg(unix)]
fn device_of(path: &str) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).ok().map(|m| m.dev())
}

/// Windows 는 묻지 않는다 — 다른 볼륨은 재파스 지점이라 `walk_files` 가 원래 넘어가지 않는다.
#[cfg(not(unix))]
fn device_of(_path: &str) -> Option<u64> {
    None
}

/// 파일 본문. `max` 를 넘으면 `None` — **자르지 않는다.**
///
/// 잘린 내용으로 해시하면 그 해시는 아무 의미가 없고, 잘린 본문에 YARA 를 걸면
/// "안 맞았다" 가 나온다. 둘 다 "재지 못했다" 여야 한다.
/// Unix 권한 비트. Windows 에서는 `None` — 있지도 않은 값을 0 으로 채우면
/// "아무 권한도 없다" 로 읽힌다.
#[cfg(unix)]
fn unix_mode(md: &std::fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(md.permissions().mode())
}

#[cfg(not(unix))]
fn unix_mode(_md: &std::fs::Metadata) -> Option<u32> {
    None
}

pub(crate) fn read_file(
    view: &impl PathView,
    path: &str,
    max: u64,
) -> Result<Option<Vec<u8>>, PlatformError> {
    let p = view.for_access(path);
    let md = std::fs::metadata(&p).map_err(|e| PlatformError::io(path, e))?;
    if md.len() > max {
        return Ok(None);
    }
    std::fs::read(&p)
        .map(Some)
        .map_err(|e| PlatformError::io(path, e))
}

/// [`FsRead::read_range`](crate::read::FsRead::read_range) 의 실제 구현 — 열고, 그 자리로 가서, 그만큼 읽는다.
///
/// 끝을 넘은 자리는 있는 데까지만 준다. 읽는 사이에 파일이 짧아졌으면 읽힌 데까지다 — 길이를 함께
/// 돌려주므로 부르는 쪽이 어긋남을 안다.
pub(crate) fn read_range(
    view: &impl PathView,
    path: &str,
    offset: u64,
    len: usize,
) -> Result<(u64, Vec<u8>), PlatformError> {
    use std::io::{ErrorKind, Read, Seek, SeekFrom};
    let p = view.for_access(path);
    let mut f = std::fs::File::open(&p).map_err(|e| PlatformError::io(path, e))?;
    let total = f.metadata().map_err(|e| PlatformError::io(path, e))?.len();
    if offset >= total {
        return Ok((total, Vec::new()));
    }
    let want = (len as u64).min(total - offset) as usize;
    f.seek(SeekFrom::Start(offset))
        .map_err(|e| PlatformError::io(path, e))?;
    let mut buf = vec![0u8; want];
    let mut got = 0usize;
    while got < want {
        match f.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(PlatformError::io(path, e)),
        }
    }
    buf.truncate(got);
    Ok((total, buf))
}

/// 흘려 읽는 조각 크기.
const STREAM_CHUNK: usize = 1024 * 1024;

/// [`FsRead::read_stream`](crate::read::FsRead::read_stream) 의 실제 구현 — 1 MiB 조각으로 읽어 넘긴다.
///
/// 크기를 먼저 보고(`read_file` 과 같은 규약), 읽는 동안에도 센다 — 그 사이에 파일이 커지면 상한을 넘은
/// 것으로 답한다. 자른 내용이 해시로 남지 않게 하려는 것이다.
pub(crate) fn read_stream(
    view: &impl PathView,
    path: &str,
    max: u64,
    sink: &mut dyn FnMut(&[u8]),
) -> Result<bool, PlatformError> {
    use std::io::{ErrorKind, Read};
    let p = view.for_access(path);
    let mut f = std::fs::File::open(&p).map_err(|e| PlatformError::io(path, e))?;
    let len = f.metadata().map_err(|e| PlatformError::io(path, e))?.len();
    if len > max {
        return Ok(false);
    }
    let mut buf = vec![0u8; STREAM_CHUNK];
    let mut total = 0u64;
    loop {
        let n = match f.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(PlatformError::io(path, e)),
        };
        if n == 0 {
            return Ok(true);
        }
        total += n as u64;
        if total > max {
            return Ok(false);
        }
        sink(&buf[..n]);
    }
}

/// 이 경로를 **봤는가 · 없는가 · 못 물었는가** (B-9 · 2026-10-27).
///
/// # 왜 `Path::exists()` 로는 안 되는가
///
/// 그것은 `metadata()` 의 **오류 전부를 `false` 로 접는다.** 그래서 선언한
/// 루트의 부모까지 막힌 트리, 도달 불가 UNC 공유, 준비되지 않은 장치가 모두
/// *"없다"* 가 된다. 열린 루트가 하나라도 함께 있으면 `all_roots_missing()` 이
/// 성립하지 않아 **경고 한 줄 없이 종료 0 "위협이 발견되지 않았습니다"** 가
/// 나갔다(실측 2026-10-27 · 적대 검증이 세 회차 연속 짚었다).
///
/// 레지스트리 쪽은 **모양만 갈라 물었다** — [`crate::read::seen`] 이 부모에게
/// 이름을 묻고 세 갈래를 돌려주는데, 백엔드(`windows.rs::subkeys`)가 열기
/// 실패를 `Ok(빈 목록)` 으로 바꿔 버려 *"모른다"* 가 **실기기에서 설 수
/// 없었다.** 그래서 부모가 ACL 로 막힌 키도 *"봤는데 없다"* 였고, 같은 종료 0
/// 이 거기서도 나갔다(실측 2026-10-27 · 적대 검증). **두 쪽 다 같은 결함을
/// 갖고 있었고, 같은 날 같은 규율로 고쳤다.**
///
/// # 부모에게 묻지 않아도 되는 이유
///
/// 레지스트리는 `key_exists` 가 참·거짓뿐이라 **있는지**는 부모를 열거해
/// 갈라야 한다. 그러나 *없는 부모*와 *막힌 부모*를 가르는 일은 거기서도
/// `open_subkey` 의 **오류 종류**가 한다 — 조상을 타고 올라가는 길도 섰지만
/// 호출이 길어질 뿐 답은 같았다. 파일은 한 걸음 더 간단해서 `metadata()` 의
/// 오류 종류 하나로 셋이 전부 갈린다.
///
/// | `metadata()` | 뜻 |
/// |---|---|
/// | `Ok` | `Present` |
/// | `NotFound` | `Absent` — 이름 해석이 실패했다(설치되지 않은 제품 등) |
/// | `NotADirectory` | `Absent` — 앞 성분이 폴더가 아니다(일반 파일 · 파일을 가리키는 링크). 그 경로는 있을 수 없다 |
/// | `PermissionDenied` | `Locked` — 있는지조차 물을 수 없다 |
/// | 그 밖 | `CannotTell` — 도달 불가 UNC · 준비 안 된 장치 · 심볼릭 고리 |
///
/// # 링크를 따라간다
///
/// `symlink_metadata` 가 아니라 `metadata` 다. 실제 디렉터리를 가리키는
/// 심볼릭 링크를 루트로 적는 것은 정상이고, 그것을 `Absent` 로 읽으면 멀쩡한
/// 선언이 무효가 된다. `Path::exists()` 도 따라갔으므로 **뜻이 바뀌지 않는다.**
pub(crate) fn look(view: &impl PathView, path: &str) -> crate::read::Seen {
    use crate::read::Seen;
    use std::io::ErrorKind;
    match std::fs::metadata(view.for_access(path)) {
        Ok(_) => Seen::Present,
        Err(e) => match e.kind() {
            // ENOTDIR — `~/.config/systemd` 가 파일이면 `~/.config/systemd/user` 는 없는 자리다. '모름' 으로 읽으면
            // 홈 안의 그 폴더가 거부로 세어져 그 기계의 해당 룰이 모두 불완전(6)이 됐다.
            ErrorKind::NotFound | ErrorKind::NotADirectory => Seen::Absent,
            ErrorKind::PermissionDenied => Seen::Locked,
            _ => Seen::CannotTell,
        },
    }
}

/// [`NamesRead::names_in`](crate::read::NamesRead::names_in) 의 실제 구현 — 폴더를 한 번 열어 이름만 읽는다.
///
/// 목록의 파일은 열지 않는다. Windows 에서 종류와 크기는 폴더 목록이 함께 주는 값이라 파일마다 다시 묻지도 않는다.
/// 링크는 따라가지 않는다 — 가리키는 곳이 네트워크 공유이면 묻는 것만으로 그 서버에 연결된다.
pub(crate) fn names_in(view: &impl PathView, dir: &str) -> crate::read::Names {
    use crate::read::{NameItem, NameKind, Names};
    use std::io::ErrorKind;
    let rd = match std::fs::read_dir(view.for_access(dir)) {
        Ok(rd) => rd,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Names::Absent
        }
        Err(_) => return Names::Unreadable,
    };
    let mut out = Vec::new();
    for e in rd {
        // 목록이 중간에 끊기면 뒤의 이름을 못 본 것이다 — 앞부분만으로 '없다' 를 말하지 않는다.
        let Ok(e) = e else { return Names::Unreadable };
        let kind = match e.file_type() {
            Ok(t) if t.is_symlink() => NameKind::Link,
            Ok(t) if t.is_dir() => NameKind::Dir,
            Ok(_) => NameKind::File,
            Err(_) => return Names::Unreadable,
        };
        out.push(NameItem {
            name: e.file_name().to_string_lossy().to_string(),
            kind,
            empty: kind == NameKind::File && e.metadata().is_ok_and(|m| m.len() == 0),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Names::Found(out)
}

/// `%NAME%` 를 전개한다. 없는 변수는 **그대로 둔다.**
///
/// 조용히 빈 문자열이 되면 `%FOO%\bar` 가 `\bar` 가 되어 전혀 다른 경로를
/// 가리킨다 — 그 경로는 존재하지 않고, 수집은 0건이 되며, 아무도 이유를 모른다.
///
/// # Linux 에서도 `%NAME%` 다
///
/// `$NAME` 이 아니다. 매니페스트 문법은 플랫폼이 갈라져서는 안 된다 — 갈라지면
/// 교차 플랫폼 플러그인이 같은 뜻을 두 번 적어야 하고, 그중 하나만 고치는 실수가
/// 생긴다. 확장 결과만 플랫폼을 따른다.
pub(crate) fn expand_percent(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        match after.find('%') {
            None => {
                out.push_str(&rest[i..]);
                return out;
            }
            Some(j) => {
                let name = &after[..j];
                match std::env::var(name) {
                    Ok(v) => out.push_str(&v),
                    Err(_) => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[j + 1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// 토큰으로 시작하면 그 뒤를 돌려준다. 대소문자를 가리지 않는다.
///
/// **토큰 길이가 글자 경계가 아니면 토큰이 아니다** — 토큰은 ASCII 이므로 그 자리가 여러 바이트 글자의 한가운데이면
/// 같을 수 없다. 바이트로 자르면 `scan_roots` 나 글롭 폴더 칸에 적은 `/srv/www/사이트` 에서 패닉했다(종료 7).
pub(crate) fn strip_token<'a>(root: &'a str, token: &str) -> Option<&'a str> {
    root.get(..token.len())
        .filter(|head| head.eq_ignore_ascii_case(token))
        .map(|_| &root[token.len()..])
}

/// 프로세스 목록을 **필요한 것까지** 새로 고친다.
///
/// # 왜 `refresh_processes` 를 그대로 쓰지 않는가
///
/// `sysinfo::System::refresh_processes` 의 기본 갱신 종류는
/// `nothing().with_memory().with_cpu().with_disk_usage().with_exe(..)` 다 —
/// **`cmd` 도 `user` 도 들어 있지 않다.** 그래서 `Process::cmd()` 가 언제나
/// 비어 있고, 그 위에 세운 것이 전부 조용히 무너진다.
///
/// 실측으로 드러났다 (설계-09 P8 워치독 하네스). `process.kill` 이
/// `cmdline_contains` 술어로 아무것도 찾지 못하는데 `image_path` 로는 찾았고,
/// WMI 는 그 명령줄을 그대로 보여 주고 있었다.
///
/// **수집기도 같은 함수를 쓴다.** 즉 지금까지 뜬 모든 스냅샷의
/// `process.cmdline` · `cmdline_decoded` · `args` · `user` 가 비어 있었다.
/// 설계-02 가 `cmdline_decoded` 를 둔 이유("인코딩은 은폐 수단이지 실행 방식이
/// 아니다 — 룰이 원문만 볼 수 있으면 `powershell -enc <base64>` 한 줄로 모든
/// 문자열 룰이 무력해진다")가 통째로 성립하지 않고 있었다.
///
/// 그래서 갱신 종류를 **한 곳에서** 정한다. 두 자리에 적으면 갈라진다.
pub(crate) fn refresh_all_processes(sys: &mut sysinfo::System) {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, UpdateKind};
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        // `environ` 은 넣지 않는다. 크고, 개인정보가 들어오며, 룰이 쓰지 않는다.
        ProcessRefreshKind::nothing()
            .with_exe(UpdateKind::Always)
            .with_cmd(UpdateKind::Always)
            .with_user(UpdateKind::Always),
    );
}

/// 프로세스 열거.
///
/// `sysinfo` 를 쓰는 이유는 `forbid(unsafe_code)` 다. `CreateToolhelp32Snapshot`
/// 이나 `NtQuerySystemInformation` 을 직접 부르려면 unsafe 가 필요하고, 그것을
/// 이 크레이트에 들이면 SDDL·복원처럼 이미 안전 래퍼로 해결한 자리들의 근거가
/// 함께 무너진다.
///
/// 임포트 테이블은 늘지 않는다 — 실측으로 `ntdll`·`kernel32`·`advapi32` 만 쓰고
/// 셋 다 이미 있다. 네트워크 심볼은 들어오지 않는다(설계-09 P6 검증 항목).
/// `default-features = false` 로 네트워크·디스크 컴포넌트를 아예 뺐다.
pub(crate) fn processes(view: &impl PathView) -> Result<Vec<RawProcess>, PlatformError> {
    let mut sys = sysinfo::System::new();
    refresh_all_processes(&mut sys);

    let mut out: Vec<RawProcess> = sys
        .processes()
        .iter()
        .map(|(pid, p)| {
            let image_path = p
                .exe()
                .map(|e| normalize::nfc(&view.for_record(&e.to_string_lossy())))
                .unwrap_or_default();
            let cmd: Vec<String> = p
                .cmd()
                .iter()
                .map(|a| a.to_string_lossy().to_string())
                .collect();
            RawProcess {
                pid: pid.as_u32(),
                ppid: p.parent().map(|x| x.as_u32()).unwrap_or(0),
                image_path,
                cmdline: normalize::nfc(&cmd.join(" ")),
                args: normalize::nfc(&cmd.iter().skip(1).cloned().collect::<Vec<_>>().join(" ")),
                user: p
                    .user_id()
                    .map(|u| u.to_string())
                    .unwrap_or_else(|| String::from("unknown")),
                start_time: remedy_sdk::utc::rfc3339(p.start_time()),
                // **여기서는 비운다.** 모듈 목록은 플랫폼마다 얻는 길이 달라
                // 공통 코드가 채울 것이 없다 — Linux 백엔드가 `/proc` 에서
                // 이어 채우고, Windows 는 열거가 unsafe 라 빈 채로 둔다
                // (`ProcessRead::processes` 의 표).
                modules: Vec::new(),
                modules_denied: false,
            }
        })
        .collect();
    // **pid 순으로 고정한다.** 열거 순서는 OS 가 정하고, 그대로 두면 같은
    // 기계를 두 번 수집한 스냅샷이 달라진다.
    out.sort_by_key(|p| p.pid);
    Ok(out)
}

/// 파일 시각 → RFC 3339 UTC. 시각을 읽지 못했거나 1970 년 앞이면 `None` 이다(계산은 `remedy_sdk::utc`).
pub(crate) fn rfc3339(t: std::io::Result<std::time::SystemTime>) -> Option<String> {
    let t = t.ok()?;
    let secs = t.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    Some(remedy_sdk::utc::rfc3339(secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 경로를 그대로 쓰는 관점. Linux 백엔드가 이것이다.
    struct Identity;
    impl PathView for Identity {
        fn for_access(&self, p: &str) -> String {
            p.to_string()
        }
        fn for_record(&self, p: &str) -> String {
            p.to_string()
        }
    }

    fn lab(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("remedy-local-{name}"));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("실험 디렉터리");
        d
    }

    #[test]
    fn a_glob_root_lists_only_matching_files_directly_under_the_folder() {
        let d = lab("glob");
        for n in ["b.js", "a.JS", "c.txt"] {
            std::fs::write(d.join(n), b"x").expect("쓰기");
        }
        std::fs::create_dir(d.join("sub.js")).expect("하위");
        std::fs::write(d.join("sub.js").join("z.js"), b"x").expect("쓰기");

        let sep = std::path::MAIN_SEPARATOR;
        let root = format!("{}{sep}*.js", d.to_str().unwrap());
        let w = walk(&Identity, &root, 100).expect("순회");
        let names: Vec<&str> = w
            .entries
            .iter()
            .map(|e| e.path.rsplit(['\\', '/']).next().unwrap())
            .collect();
        // 폴더(`sub.js`)도 하위의 `z.js` 도 담지 않는다. 대소문자는 Windows 에서만 접는다.
        if cfg!(windows) {
            assert_eq!(names, vec!["a.JS", "b.js"]);
        } else {
            assert_eq!(names, vec!["b.js"]);
        }
        assert!(w.entries.iter().all(|e| !e.is_dir));
        assert_eq!((w.denied, w.truncated), (0, false));

        // 폴더가 없으면 볼 것이 없다 — 못 본 것이 아니다.
        let gone = format!("{}{sep}nope{sep}*.js", d.to_str().unwrap());
        let w = walk(&Identity, &gone, 100).expect("순회");
        assert!(w.entries.is_empty());
        assert_eq!(w.denied, 0);
    }

    /// **폴더 칸이 드라이브 뿌리인 글롭 뿌리는 그 드라이브의 뿌리를 연다.** `E:\*.lnk` 를 나누면 폴더 칸이 `E:` 인데
    /// Windows 에서 `E:` 는 그 드라이브의 **지금 폴더**다 — 그대로 열면 뿌리가 아닌 곳(이 시험에서는 이 크레이트의
    /// 폴더)을 걷고 `D:Cargo.toml` 처럼 구분자 없는 경로를 담았다. 담는 것은 뿌리 바로 아래의 맞는 파일뿐이다.
    #[cfg(windows)]
    #[test]
    fn a_glob_root_on_a_drive_root_walks_the_root_of_that_drive() {
        use remedy_sdk::catalog::Platform;
        let cwd = std::env::current_dir().expect("지금 폴더");
        assert!(
            cwd.join("Cargo.toml").is_file(),
            "전제: 지금 폴더에 맞는 파일이 있다"
        );
        let drive = cwd.to_str().unwrap()[..2].to_string();
        let top = format!("{drive}\\");
        assert_ne!(
            cwd.to_str().unwrap(),
            top,
            "전제: 지금 폴더가 뿌리가 아니다"
        );

        let want_name = normalize::for_compare("*.toml", Platform::Windows);
        let mut want: Vec<String> = std::fs::read_dir(&top)
            .expect("뿌리")
            .flatten()
            .filter(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                normalize::name_matches(&normalize::for_compare(&n, Platform::Windows), &want_name)
            })
            .filter(|e| e.metadata().is_ok_and(|m| !m.is_dir()))
            .map(|e| format!("{top}{}", e.file_name().to_string_lossy()))
            .collect();
        want.sort();

        let w = walk(&Identity, &format!("{drive}\\*.toml"), 10_000).expect("순회");
        let got: Vec<&str> = w.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(got, want, "뿌리 바로 아래의 맞는 파일만 담아야 한다");
        assert_eq!((w.denied, w.truncated), (0, false));
    }

    /// 이름이 맞는 파일만 담고 **상한도 그것으로만 센다** — 폴더와 맞지 않는 파일은 담지도 세지도 않는다
    /// (코어 1.11.0). 대소문자는 어느 플랫폼에서나 가리지 않는다(`APP.JAR`).
    #[test]
    fn walk_files_keeps_only_matching_files_and_counts_only_them() {
        let d = lab("walk-files");
        let deep = d.join("opt").join("app").join("WEB-INF").join("lib");
        std::fs::create_dir_all(&deep).expect("하위");
        for n in ["log4j-core-2.14.1.jar", "APP.JAR", "readme.txt"] {
            std::fs::write(deep.join(n), b"x").expect("쓰기");
        }
        for i in 0..20 {
            std::fs::write(d.join(format!("noise-{i}.log")), b"x").expect("쓰기");
        }
        let names = vec!["*.jar".to_string()];
        let root = d.to_str().unwrap();
        // 상한 2 — 맞지 않는 파일 20개와 폴더 넷이 세어지면 여기서 잘린다.
        let w = walk_files(&Identity, root, 2, &names, false).expect("순회");
        let mut got: Vec<&str> = w
            .entries
            .iter()
            .map(|e| e.path.rsplit(['\\', '/']).next().unwrap())
            .collect();
        got.sort();
        assert_eq!(got, vec!["APP.JAR", "log4j-core-2.14.1.jar"]);
        assert!(!w.truncated, "맞지 않는 것까지 세었다");
        assert!(w.entries.iter().all(|e| !e.is_dir && e.size == 1));

        // 이름 꼴이 비면 파일 전부다 — 폴더는 여전히 담지 않는다.
        let w = walk_files(&Identity, root, 1000, &[], true).expect("순회");
        assert_eq!(w.entries.len(), 23);
        assert!(w.entries.iter().all(|e| !e.is_dir));

        // 상한에 닿으면 잘림이 선다.
        let w = walk_files(&Identity, root, 1, &names, false).expect("순회");
        assert!(w.truncated && w.entries.len() == 1);
    }

    fn leaf_names(w: &WalkResult) -> Vec<&str> {
        w.entries
            .iter()
            .map(|e| e.path.rsplit(['\\', '/']).next().unwrap())
            .collect()
    }

    /// L1 — **바로 아래의 폴더만** 담는다(코어 1.27.0 · 홈 찾기). 파일(`aquota.user`) · 홈 안의 폴더(`alice/.aaa`)
    /// · 폴더를 가리키는 링크는 담지 않는다(링크는 유닉스에서만 만든다 — Windows 는 권한이 있어야 만든다).
    #[test]
    fn subdirs_lists_only_the_folders_directly_under() {
        let d = lab("subdirs");
        std::fs::create_dir_all(d.join("alice").join(".aaa")).expect("하위");
        std::fs::create_dir(d.join("bob")).expect("하위");
        std::fs::write(d.join("aquota.user"), b"x").expect("쓰기");
        std::fs::write(d.join("alice").join(".bash_logout"), b"x").expect("쓰기");
        #[cfg(unix)]
        std::os::unix::fs::symlink(d.join("bob"), d.join("link")).expect("링크");

        let w = subdirs(&Identity, d.to_str().unwrap(), 100).expect("읽기");
        assert_eq!(leaf_names(&w), vec!["alice", "bob"]);
        assert!(w.entries.iter().all(|e| e.is_dir && !e.is_reparse));
        assert_eq!((w.denied, w.truncated), (0, false));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// L2 — 상한은 **폴더 수**로 센다. 파일이 많아도 잘리지 않고, 폴더가 넘치면 이름 차례로 앞의 것만 담고
    /// 잘림을 세운다.
    #[test]
    fn subdirs_counts_only_folders_against_the_limit() {
        let d = lab("subdirs-limit");
        for i in 0..5 {
            std::fs::write(d.join(format!("aquota.{i}")), b"x").expect("쓰기");
        }
        for n in ["test", "alice", "bob"] {
            std::fs::create_dir(d.join(n)).expect("하위");
        }
        let root = d.to_str().unwrap();
        let w = subdirs(&Identity, root, 3).expect("읽기");
        assert_eq!(leaf_names(&w), vec!["alice", "bob", "test"]);
        assert!(!w.truncated, "파일까지 세었다");

        let w = subdirs(&Identity, root, 2).expect("읽기");
        assert_eq!(leaf_names(&w), vec!["alice", "bob"]);
        assert!(w.truncated, "상한에 걸렸는데 말하지 않았다");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// L3 — 없는 폴더는 빈 결과다. `/home` 이 없는 기계는 정상이다 — 못 본 것으로 세면 그 신호가 죽는다.
    #[test]
    fn subdirs_of_a_missing_folder_is_empty_not_denied() {
        let d = lab("subdirs-missing");
        let w = subdirs(&Identity, d.join("nope").to_str().unwrap(), 10).expect("읽기");
        assert!(w.entries.is_empty());
        assert_eq!((w.denied, w.truncated), (0, false));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// L4 — 있는데 열리지 않는 자리는 **거부로 센다**. 폴더가 아닌 자리(파일)로 잰다 — 권한을 빼서 막는 시험은
    /// root 에게 열려 컨테이너(root)에서 공허해진다.
    #[test]
    fn subdirs_of_a_place_that_will_not_open_is_denied() {
        let d = lab("subdirs-denied");
        let f = d.join("aquota.user");
        std::fs::write(&f, b"x").expect("쓰기");
        let w = subdirs(&Identity, f.to_str().unwrap(), 10).expect("읽기");
        assert!(w.entries.is_empty());
        assert_eq!((w.denied, w.denied_paths.len()), (1, 1));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 걷기 뒤에 짚어 읽기 — 끝을 넘은 자리는 있는 데까지, 길이는 늘 지금 길이다.
    #[test]
    fn a_ranged_read_returns_the_current_length_and_what_is_there() {
        let d = lab("range");
        let p = d.join("a.bin");
        std::fs::write(&p, (0u8..100).collect::<Vec<_>>()).expect("쓰기");
        let path = p.to_str().unwrap();
        let (total, b) = read_range(&Identity, path, 10, 5).expect("읽기");
        assert_eq!((total, b), (100, vec![10, 11, 12, 13, 14]));
        let (total, b) = read_range(&Identity, path, 98, 50).expect("읽기");
        assert_eq!((total, b), (100, vec![98, 99]));
        let (total, b) = read_range(&Identity, path, 500, 5).expect("읽기");
        assert_eq!((total, b.len()), (100, 0));
    }

    #[test]
    fn a_streamed_read_hands_over_every_byte_in_chunks_and_respects_the_cap() {
        // 조각 하나보다 큰 파일 — 조각 경계가 값에 끼어들지 않는지 본다.
        let d = lab("stream");
        let body: Vec<u8> = (0..STREAM_CHUNK * 2 + 7).map(|i| (i % 251) as u8).collect();
        let f = d.join("big.bin");
        std::fs::write(&f, &body).expect("쓰기");
        let path = f.to_str().unwrap();

        let mut got = Vec::new();
        let mut chunks = 0;
        let whole = read_stream(&Identity, path, body.len() as u64, &mut |c| {
            got.extend_from_slice(c);
            chunks += 1;
        })
        .expect("읽기");
        assert!(whole);
        assert_eq!(got, body, "조각을 이은 것이 원문과 다르다");
        assert!(chunks >= 3, "한 번에 읽었다 — 본문을 들고 있다: {chunks}");

        // 상한보다 크면 읽지 않고 그렇다고 답한다 — 자른 내용으로 해시하지 않는다.
        let mut touched = false;
        let whole = read_stream(&Identity, path, body.len() as u64 - 1, &mut |_| {
            touched = true
        })
        .expect("읽기");
        assert!(!whole);
        assert!(!touched);

        // 없는 파일은 오류다 — 없는 것을 빈 해시로 만들지 않는다.
        assert!(read_stream(&Identity, d.join("nope").to_str().unwrap(), 1, &mut |_| {}).is_err());
    }

    #[test]
    fn walking_the_same_tree_twice_gives_the_same_order() {
        // **순서가 흔들리면 diff 가 아무것도 말해 주지 않는다.** 파일 시스템의
        // 열거 순서는 보장되지 않으므로 우리가 정렬해야 한다.
        let d = lab("order");
        for n in ["c.txt", "a.txt", "b.txt"] {
            std::fs::write(d.join(n), b"x").expect("쓰기");
        }
        std::fs::create_dir(d.join("sub")).expect("하위");
        std::fs::write(d.join("sub").join("z.txt"), b"x").expect("쓰기");

        let one = walk(&Identity, d.to_str().unwrap(), 100).expect("순회");
        let two = walk(&Identity, d.to_str().unwrap(), 100).expect("순회");
        assert_eq!(one.entries, two.entries);
        let names: Vec<&str> = one
            .entries
            .iter()
            .filter(|e| !e.is_dir)
            .map(|e| e.path.rsplit(['\\', '/']).next().unwrap())
            .collect();
        assert_eq!(names, vec!["a.txt", "b.txt", "c.txt", "z.txt"]);

        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn hitting_the_limit_says_so() {
        // 잘린 것을 "전부 봤다" 로 보고하면 그 스냅샷 위의 판정이 전부 근거를
        // 잃는다.
        let d = lab("limit");
        for i in 0..5 {
            std::fs::write(d.join(format!("{i}.txt")), b"x").expect("쓰기");
        }
        let w = walk(&Identity, d.to_str().unwrap(), 2).expect("순회");
        assert!(w.truncated, "상한에 걸렸는데 말하지 않았다");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_missing_root_is_a_denied_directory_not_an_empty_result() {
        // 없는 경로를 조용히 빈 결과로 돌려주면 `scan_roots` 오타가 "위협 없음"
        // 이 된다 (관측 01 D2).
        let w = walk(&Identity, "/no/such/place/at/all", 100).expect("순회");
        assert!(w.entries.is_empty());
        assert_eq!(w.denied, 1, "열지 못한 사실이 세어지지 않았다");
    }

    #[test]
    fn a_file_over_the_cap_comes_back_as_none_not_truncated() {
        // 잘린 본문으로 해시하면 그 해시는 아무 의미가 없다.
        let d = lab("cap");
        let f = d.join("big.bin");
        std::fs::write(&f, vec![0u8; 100]).expect("쓰기");
        assert_eq!(
            read_file(&Identity, f.to_str().unwrap(), 50).expect("읽기"),
            None
        );
        assert_eq!(
            read_file(&Identity, f.to_str().unwrap(), 100)
                .expect("읽기")
                .map(|v| v.len()),
            Some(100)
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_unknown_variable_stays_put() {
        // 빈 문자열이 되면 `%FOO%/bar` 가 `/bar` 가 되어 전혀 다른 곳을 가리킨다.
        let name = "REMEDY_NO_SUCH_VAR_9F3A";
        assert_eq!(
            expand_percent(&format!("%{name}%/bar")),
            format!("%{name}%/bar")
        );
    }

    #[test]
    fn an_unpaired_percent_is_left_alone() {
        assert_eq!(expand_percent("50% off"), "50% off");
    }

    #[test]
    fn a_designated_token_is_recognised_case_insensitively() {
        // 룰이 `%AllUserProfiles%` 로 적었다고 펼쳐지지 않으면, 그 플러그인은
        // 존재하지 않는 경로를 보며 0건을 보고한다.
        assert_eq!(
            strip_token("%ALLUSERPROFILES%\\x", "%ALLUSERPROFILES%"),
            Some("\\x")
        );
        assert_eq!(
            strip_token("%AllUserProfiles%\\x", "%ALLUSERPROFILES%"),
            Some("\\x")
        );
        assert_eq!(strip_token("%APPDATA%\\x", "%ALLUSERPROFILES%"), None);
        assert_eq!(strip_token("%ALL%", "%ALLUSERPROFILES%"), None);
    }

    /// **토큰 길이가 글자 한가운데에 떨어져도 자르지 않는다.** 글롭 폴더 칸(코어 1.27.0)은 토큰이 없어도 펴는 쪽을
    /// 지나므로, `'트'`(15..18바이트) · `'알'`(15..18바이트)을 17바이트에서 자르면 수집 단계가 패닉했다(종료 7).
    #[test]
    fn a_token_length_inside_a_character_is_not_a_token() {
        assert_eq!(
            strip_token("/srv/www/사이트/uploads", "%ALLUSERPROFILES%"),
            None
        );
        assert_eq!(
            strip_token("C:\\ProgramData\\알약", "%ALLUSERPROFILES%"),
            None
        );
        assert_eq!(strip_token("/srv/www/사이트", "%FIXED_DISKS%"), None);
    }

    /// **앞 성분이 일반 파일인 자리는 없는 자리다**(ENOTDIR). 그 경로는 있을 수 없다 — 사용자 홈의
    /// `~/.config/systemd` 가 파일이면 `~/.config/systemd/user` 는 systemd 도 읽지 못한다. 그것을 '모름' 으로 읽으면
    /// 홈 안의 유닛 · 자동실행 폴더가 거부로 세어져, 그 기계의 해당 룰이 모두 불완전(6)이 됐다. 링크 고리(ELOOP)는
    /// 그대로 '모름' 이다 — 있는지 끝까지 물을 수 없는 자리다.
    #[test]
    fn a_path_under_a_regular_file_is_not_there() {
        use crate::read::Seen;
        let d = lab("look-under-file");
        std::fs::write(d.join("f"), b"x").expect("쓰기");
        let sep = std::path::MAIN_SEPARATOR;
        let base = d.to_str().unwrap();
        assert_eq!(look(&Identity, &format!("{base}{sep}f")), Seen::Present);
        for p in [
            format!("{base}{sep}f{sep}sub"),
            format!("{base}{sep}f{sep}sub{sep}deeper"),
        ] {
            assert_eq!(look(&Identity, &p), Seen::Absent, "{p}");
        }
        #[cfg(unix)]
        {
            let lp = d.join("loop");
            std::os::unix::fs::symlink(&lp, &lp).expect("링크");
            assert_eq!(
                look(&Identity, lp.to_str().unwrap()),
                Seen::CannotTell,
                "링크 고리는 '모름' 이다"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
