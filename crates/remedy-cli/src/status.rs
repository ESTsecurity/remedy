//! 상태 파일 — `--status-file <파일>`. 이 호출이 어떻게 끝났는지(번호 · 원인 · 다룬 회차)를 JSON 한 줄로 남긴다(꼴은
//! `docs/plugin-guide/machine/status.schema.json` · [`remedy_sdk::artifact::StatusFile`]). 무인 배포가 표준 오류 글을
//! 읽지 않고 끝을 가르게 하려는 것이다.
//!
//! # 차례
//!
//! 1. **떼기**([`take`]) — 인자를 UTF-8 로 읽기 전에(`args_os`) 뗀다. 그래야 인자 해석 전의 4 · 5 와 패닉의 7 까지 이
//!    파일에 남는다. 값이 없거나 · 옵션처럼 보이거나 · 비었거나 · `-` 거나 · 두 번이거나 · 명령줄의 다른 낱말과 같은
//!    파일이거나 · `--out-dir` 폴더 바로 안이면 4 로 멈추고 **아무 파일도 지우거나 쓰지 않는다** — 같은 파일을 받으면
//!    시작에 `--plan` 을 지우고 끝에 `--events` 를 덮어쓰고, 결과 폴더 안을 받으면 끝에 `result.json` 을 덮어쓴다.
//! 2. **시작**([`begin`]) — 지난 상태 파일을 지우고(없으면 괜찮다) 같은 폴더에 짐작할 수 없는 이름의 파일을 새로 만들었다
//!    지워 쓸 수 있는지 본다. 안 되면 4 이고 상태 파일은 없다. 그 자리에 보통 파일이 아닌 것(링크 · 폴더 · 장치)이 있거나
//!    경로가 파일 이름으로 끝나지 않으면(구분자 · `.` · `..`) 아무것도 지우지 않고 4 다. 무결성 검사 · 권한 문보다 앞이다 — 남은 지난 파일을 이번 끝으로
//!    읽지 않게.
//! 3. **끝**([`write`]) — 프로세스 끝에 마지막으로 쓴다(결과 · 이벤트 파일보다 뒤). 같은 폴더에 새로 만든 임시 파일에 쓴
//!    뒤 이름을 바꾼다 — 읽는 쪽이 반쯤 쓴 파일을 보지 않고, 모두 쓰는 폴더(`/tmp`)에 남이 놓은 링크를 따라 쓰지 않는다.
//!    쓰지 못해도 종료 코드는 그대로다(그 사실은 표준 오류 한 줄).
//!
//! 쓰는 자리는 셋이다 — `main` 의 끝 깔때기 · UTF-8 이 아닌 인자 갈래 · 패닉 훅. 패닉 훅은 [`PATH`](OnceLock)와
//! [`RUN`] 의 `try_lock` 만 쓰고 실패를 삼킨다.

use remedy_sdk::artifact::{Reason, StatusFile};
use remedy_sdk::i18n::Lang;
use std::ffi::{OsStr, OsString};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// 옵션 이름 — 전역 옵션이라 명령줄 어디에 와도 된다.
pub(crate) const OPTION: &str = "--status-file";

/// 이 호출의 상태 파일 — [`begin`] 이 쓸 수 있음을 확인한 뒤 한 번 정한다.
static PATH: OnceLock<PathBuf> = OnceLock::new();

/// 이 호출이 다룬 회차 — 회차 여럿을 다뤘으면(`--run` 없는 `resume`) 싣지 않는다.
static RUN: Mutex<Run> = Mutex::new(Run::None);

enum Run {
    None,
    One(String),
    Many,
}

/// 상태 파일을 받았는가.
pub(crate) fn given() -> bool {
    PATH.get().is_some()
}

/// 이 호출이 다룬 회차를 적는다 — 상태 파일의 `run_id`(지원 묶음 `--run` 에 줄 값). 다른 회차를 또 적으면 뺀다.
pub(crate) fn note_run(run_id: &str) {
    let mut run = RUN.lock().unwrap_or_else(|e| e.into_inner());
    *run = match std::mem::replace(&mut *run, Run::None) {
        Run::None => Run::One(run_id.to_string()),
        Run::One(seen) if seen == run_id => Run::One(seen),
        Run::One(_) | Run::Many => Run::Many,
    };
}

/// [`take`] 가 받지 않은 까닭 — 명령은 4 로 멈추고 아무 파일도 지우거나 쓰지 않는다.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// 옵션 뒤에 값이 없다.
    NoValue,
    /// 값이 `--` 로 시작한다 — 경로가 빠지고 다음 옵션이 왔다.
    LooksLikeOption(String),
    /// 값이 빈 글이다.
    Empty,
    /// 값이 `-`(표준 출력)다 — 화면은 사람과 다른 쪽이 읽는다.
    Stdout,
    /// 옵션을 두 번 주었다.
    Twice,
    /// 명령줄의 다른 낱말과 같은 파일이다(그 낱말).
    SameAs(String),
    /// `--out-dir` 폴더 바로 안이다(그 폴더) — 그 폴더에 결과 파일(`scan.json` · `plan.json` · `result.json` 등)을 쓴다.
    InOutDir(String),
    /// 상태 폴더 안이다(그 폴더) — 시작에 지우고 끝에 덮어쓰므로 그 폴더의 격리물 · 키 · 저널을 잃을 수 있다.
    InStateDir(String),
}

impl Refusal {
    /// 표준 오류 한 줄 — 언어를 정하기 전이라 두 말을 함께 적는다(`not_utf8_message` 와 같은 꼴).
    pub(crate) fn line(&self) -> String {
        match self {
            Refusal::NoValue => format!(
                "{OPTION} 뒤에 파일 경로가 없습니다 / {OPTION} needs a file path"
            ),
            Refusal::LooksLikeOption(v) => format!(
                "{OPTION} 뒤에 파일 경로 대신 옵션({v})이 왔습니다 / {OPTION} got an option ({v}) instead of a file path"
            ),
            Refusal::Empty => format!(
                "{OPTION} 의 경로가 비어 있습니다 / the {OPTION} path is empty"
            ),
            Refusal::Stdout => format!(
                "{OPTION} 은 표준 출력(-)에 쓰지 않습니다 — 파일 경로를 주십시오 / {OPTION} does not write to standard output (-); give a file path"
            ),
            Refusal::Twice => format!(
                "{OPTION} 을 두 번 주었습니다 — 한 번만 주십시오 / {OPTION} was given twice; give it once"
            ),
            Refusal::SameAs(v) => format!(
                "{OPTION} 의 경로가 명령줄의 다른 값({v})과 같은 파일이라 받지 않습니다 — 다른 경로를 주십시오 / the {OPTION} path is the same file as another value on the command line ({v}); give a different path"
            ),
            Refusal::InOutDir(v) => format!(
                "{OPTION} 의 경로가 결과 파일을 쓰는 --out-dir 폴더({v}) 안이라 받지 않습니다 — 다른 폴더를 주십시오 / the {OPTION} path is inside the --out-dir folder ({v}), where the result files are written; give another folder"
            ),
            Refusal::InStateDir(v) => format!(
                "{OPTION} 의 경로가 상태 폴더({v}) 안이라 받지 않습니다 — 시작에 지우고 끝에 덮어쓰므로 그 폴더의 파일을 잃을 수 있습니다. 상태 폴더 밖의 경로를 주십시오 / the {OPTION} path is inside the state folder ({v}); it is deleted at the start and overwritten at the end, so files there could be lost. Give a path outside the state folder"
            ),
        }
    }
}

/// 명령줄(`args_os` — 첫 낱말은 실행 파일)에서 `--status-file <파일>` 을 뗀다. 돌려주는 것은 실행 파일을 뺀 나머지
/// 낱말(차례 그대로)과 그 경로다 — 옵션이 없으면 경로는 `None` 이고 나머지는 받은 그대로다.
pub(crate) fn take(all: Vec<OsString>) -> Result<(Vec<OsString>, Option<OsString>), Refusal> {
    let mut words = all.into_iter();
    let program = words.next();
    let mut rest = Vec::new();
    let mut path: Option<OsString> = None;
    while let Some(w) = words.next() {
        if w != OPTION {
            rest.push(w);
            continue;
        }
        if path.is_some() {
            return Err(Refusal::Twice);
        }
        let v = words.next().ok_or(Refusal::NoValue)?;
        if v.as_encoded_bytes().starts_with(b"--") {
            // 그 낱말이 또 이 옵션이면 두 번이다.
            if v == OPTION {
                return Err(Refusal::Twice);
            }
            return Err(Refusal::LooksLikeOption(v.to_string_lossy().into_owned()));
        }
        if v.is_empty() {
            return Err(Refusal::Empty);
        }
        if v == "-" {
            return Err(Refusal::Stdout);
        }
        path = Some(v);
    }
    let Some(path) = path else {
        return Ok((rest, None));
    };
    // 다른 낱말(실행 파일 포함)과 같은 파일이면 받지 않는다 — 시작에 지우고 끝에 덮어쓰기 때문이다.
    let exe = std::env::current_exe().ok().map(PathBuf::into_os_string);
    let others = program.iter().chain(rest.iter()).chain(exe.iter());
    for other in others {
        if same_file(&path, other) {
            return Err(Refusal::SameAs(other.to_string_lossy().into_owned()));
        }
    }
    // 결과 폴더 바로 안이면 받지 않는다 — 끝의 이름 바꾸기가 그 폴더의 결과 파일(같은 이름이면)을 덮는다.
    let out_dirs = rest
        .windows(2)
        .filter(|w| w[0] == "--out-dir")
        .map(|w| &w[1]);
    for dir in out_dirs {
        if directly_in(&path, dir) {
            return Err(Refusal::InOutDir(dir.to_string_lossy().into_owned()));
        }
    }
    // 상태 폴더 안이면 받지 않는다 — 시작에 지우므로 그 폴더의 격리물 · `machine.key` · 저널을 잃는다(2026-12-15).
    for dir in state_dirs(&rest) {
        if inside(&path, &dir) {
            return Err(Refusal::InStateDir(dir.display().to_string()));
        }
    }
    Ok((rest, Some(path)))
}

/// 이 호출이 쓰는 상태 폴더 — `--state-dir` 의 값(주지 않았으면 기본 상태 폴더)과, `--container` 의 격리물이 놓인 상태
/// 폴더([`crate::restore_cmd::state_home_of`]).
fn state_dirs(rest: &[OsString]) -> Vec<PathBuf> {
    let value_of = |name: &'static str| {
        rest.windows(2)
            .filter(move |w| w[0] == name)
            .map(|w| PathBuf::from(&w[1]))
    };
    let mut dirs: Vec<PathBuf> = value_of("--state-dir").collect();
    if dirs.is_empty() {
        dirs.push(remedy_core::restore::default_state_dir());
    }
    dirs.extend(value_of("--container").filter_map(|c| crate::restore_cmd::state_home_of(&c)));
    dirs
}

/// 파일이 그 폴더 바로 안에 있는가 — 파일의 폴더와 그 폴더를 같은 [`resolved`] 로 편 자리가 같다(Windows 는 대소문자를
/// 가리지 않는다). 아직 없는 결과 폴더도 같은 꼴로 펴 견준다.
fn directly_in(file: &OsStr, dir: &OsStr) -> bool {
    if file.is_empty() || dir.is_empty() {
        return false;
    }
    let Ok(abs) = std::path::absolute(Path::new(file)) else {
        return false;
    };
    let Some(parent) = abs.parent() else {
        return false;
    };
    match (resolved(parent), resolved(Path::new(dir))) {
        (Some(x), Some(y)) => fold(&x) == fold(&y),
        _ => false,
    }
}

/// 두 낱말이 같은 파일을 가리키는가 — 글이 같거나, 절대 경로로 편 꼴이 같거나(Windows 는 대소문자를 가리지 않는다),
/// 둘 다(또는 그 폴더가) 디스크에 있어 링크를 푼 자리가 같다. `restore` 의 `--events` 도 이것으로 가린다.
pub(crate) fn same_file(a: &OsStr, b: &OsStr) -> bool {
    if a == b {
        return true;
    }
    if a.is_empty() || b.is_empty() {
        return false;
    }
    match (resolved(Path::new(a)), resolved(Path::new(b))) {
        (Some(x), Some(y)) => fold(&x) == fold(&y),
        _ => false,
    }
}

/// `p` 가 폴더 `dir` 안(몇 겹 아래든)에 있는가 — 둘 다 [`resolved`] 로 편 자리로 견준다(Windows 는 대소문자를 가리지
/// 않는다). `restore` 의 `--events` 가 상태 폴더 · 되돌릴 폴더 안인지 이것으로 본다.
pub(crate) fn inside(p: &OsStr, dir: &Path) -> bool {
    match (resolved(Path::new(p)), resolved(dir)) {
        (Some(x), Some(y)) => PathBuf::from(fold(&x)).starts_with(PathBuf::from(fold(&y))),
        _ => false,
    }
}

/// 디스크의 자리 — 파일이 있으면 링크를 푼 자리, 없으면 **있는 가장 가까운 조상**의 링크를 푼 자리 + 나머지 성분,
/// 조상이 하나도 풀리지 않으면 절대 경로로 편 꼴. 없는 폴더 아래의 경로도 있는 폴더와 같은 꼴(Windows 는 `\\?\`)로 펴
/// 견준다 — 섞이면 같은 폴더 안이어도 다른 자리로 읽힌다(2026-12-15).
fn resolved(p: &Path) -> Option<PathBuf> {
    if let Ok(c) = std::fs::canonicalize(p) {
        return Some(c);
    }
    let abs = std::path::absolute(p).ok()?;
    let mut rest: Vec<&OsStr> = Vec::new();
    let mut at = abs.as_path();
    while let (Some(dir), Some(name)) = (at.parent(), at.file_name()) {
        rest.push(name);
        if let Ok(mut d) = std::fs::canonicalize(dir) {
            d.extend(rest.iter().rev());
            return Some(d);
        }
        at = dir;
    }
    Some(abs)
}

#[cfg(windows)]
fn fold(p: &Path) -> String {
    p.to_string_lossy().to_lowercase()
}

#[cfg(not(windows))]
fn fold(p: &Path) -> &OsStr {
    p.as_os_str()
}

/// 시작 — 지난 상태 파일을 지우고 같은 폴더에 쓸 수 있는지 본다. 되면 이 호출의 상태 파일로 정한다. 안 되면 표준 오류에
/// 낼 한 줄(두 말 — 언어를 정하기 전이다)을 돌려준다.
pub(crate) fn begin(path: OsString) -> Result<(), String> {
    let path = PathBuf::from(path);
    prepare(&path).map_err(|e| {
        format!(
            "상태 파일을 쓸 수 없는 자리라 멈춥니다 / the status file cannot be written there, so stopping: {}: {e}",
            path.display()
        )
    })?;
    let _ = PATH.set(path);
    Ok(())
}

/// [`begin`] 의 몸 — 지난 파일 지우기(없으면 괜찮다)와 쓸 수 있는지 보기. 시험이 경로를 주고 부른다.
///
/// 그 자리에 보통 파일이 아닌 것(링크 · 폴더 · 장치 · FIFO — `/dev/null` · `/dev/stdout` 등)이 있거나 경로가 파일
/// 이름으로 끝나지 않으면 **아무것도 지우지 않고** 멈춘다 — 받으면 시작에 그것을 지우고 끝의 이름 바꾸기가 그 자리에 보통
/// 파일을 놓는다(root 로 부른 리눅스에서 `/dev/null` 이 사라진다).
pub(crate) fn prepare(path: &Path) -> std::io::Result<()> {
    if ends_without_a_name(path) {
        return Err(not_a_plain_file());
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_file() => return Err(not_a_plain_file()),
        Ok(_) => std::fs::remove_file(path)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let (probe, at) = temp_beside(path)?;
    drop(probe);
    std::fs::remove_file(&at)
}

/// 경로 글이 파일 이름으로 끝나지 않는다 — 구분자(`st.json/` — Windows 는 `\` 도) · `.` · `..` 로 끝난다. 경로 해석은
/// 끝의 구분자 · `.` 을 지워(`st.json/.` 의 이름은 `st.json`) 시작 확인은 다른 자리를 보고, 리눅스에서는 끝의 이름
/// 바꾸기가 늘 실패한다.
fn ends_without_a_name(p: &Path) -> bool {
    match p.file_name() {
        Some(name) => !p
            .as_os_str()
            .as_encoded_bytes()
            .ends_with(name.as_encoded_bytes()),
        None => true,
    }
}

/// [`prepare`] 가 받지 않는 자리 — [`begin`] 의 두 말 한 줄 끝에 붙는다(언어를 정하기 전이다).
fn not_a_plain_file() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "보통 파일의 자리가 아닙니다(링크 · 폴더 · 장치 · 파일 이름으로 끝나지 않는 경로) / not a place for a plain file (a link, folder, device or a path that does not end in a file name)",
    )
}

/// 상태 파일을 쓰지 못했다.
pub(crate) struct Unwritten {
    path: PathBuf,
    error: std::io::Error,
}

impl Unwritten {
    /// 표준 오류 한 줄 — 언어를 알면 그 말로, 모르면(언어를 정하기 전) 두 말을 함께.
    pub(crate) fn line(&self, lang: Option<Lang>) -> String {
        let (p, e) = (self.path.display(), &self.error);
        match lang {
            Some(lang) => format!(
                "{} {}",
                lang.t("주의", "Note"),
                lang.pick(
                    format!("상태 파일을 쓰지 못했습니다 — 종료 코드는 그대로입니다 ({p}): {e}"),
                    format!("could not write the status file; the exit code stands ({p}): {e}"),
                )
            ),
            None => format!(
                "주의: 상태 파일을 쓰지 못했습니다 / Note: could not write the status file — {p}: {e}"
            ),
        }
    }
}

/// 다룬 회차를 읽을 때 기다리는가 — 패닉 훅은 기다리지 않는다(패닉이 그 잠금을 쥔 채 났을 수 있다).
#[derive(Clone, Copy)]
pub(crate) enum Wait {
    Yes,
    No,
}

/// 끝 — 상태 파일을 받았으면 이 끝을 쓴다. 받지 않았으면 아무것도 하지 않는다.
pub(crate) fn write(
    reason: Reason,
    detail: Option<&'static str>,
    wait: Wait,
) -> Result<(), Unwritten> {
    let Some(path) = PATH.get() else {
        return Ok(());
    };
    let run = match wait {
        Wait::Yes => match &*RUN.lock().unwrap_or_else(|e| e.into_inner()) {
            Run::One(id) => Some(id.clone()),
            Run::None | Run::Many => None,
        },
        Wait::No => match RUN.try_lock() {
            Ok(run) => match &*run {
                Run::One(id) => Some(id.clone()),
                Run::None | Run::Many => None,
            },
            Err(_) => None,
        },
    };
    let status = StatusFile::new(reason, detail, run.as_deref());
    write_to(path, &status).map_err(|error| Unwritten {
        path: path.clone(),
        error,
    })
}

/// `status` 를 `path` 에 쓴다 — 같은 폴더에 새로 만든 임시 파일에 쓰고 이름을 바꾼다. 실패하면 임시 파일을 지운다.
pub(crate) fn write_to(path: &Path, status: &StatusFile) -> std::io::Result<()> {
    let mut body = serde_json::to_vec(status).map_err(std::io::Error::other)?;
    body.push(b'\n');
    let (mut file, at) = temp_beside(path)?;
    let wrote = file.write_all(&body).and_then(|()| file.sync_data());
    drop(file);
    let done = wrote.and_then(|()| std::fs::rename(&at, path));
    if done.is_err() {
        let _ = std::fs::remove_file(&at);
    }
    done
}

/// `path` 옆에 새로 만든(있으면 실패하는) 임시 파일 — 이름에 짐작할 수 없는 값을 넣는다. 남이 미리 놓은 파일 · 링크는
/// 열지 않는다(`create_new`).
fn temp_beside(path: &Path) -> std::io::Result<(std::fs::File, PathBuf)> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let mut last = None;
    for _ in 0..4 {
        let at = dir.join(format!(
            ".remedy-status-{}-{:016x}.tmp",
            std::process::id(),
            unguessable()
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&at)
        {
            Ok(f) => return Ok((f, at)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("temp name")))
}

/// 짐작할 수 없는 64비트 값 — 표준 라이브러리의 해시 열쇠(프로세스마다 OS 난수로 정한다)에 지금 시각을 섞는다. 새 의존을
/// 들이지 않는다.
fn unguessable() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h.write_u128(nanos);
    h.finish()
}
