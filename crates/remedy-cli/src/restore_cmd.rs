//! 되돌리기 — 회차 목록 · 복원 계획 · 복원(2026-11-17 에 main.rs 에서 옮겼다).

use super::*;

/// 명령줄에서 열쇠를 모은다. 실제 선택은 `remedy-core` 가 한다.
pub(super) fn key_source(
    a: &Args,
    state_dir: &std::path::Path,
) -> Result<remedy_core::restore::KeySource, Failure> {
    let mut src = remedy_core::restore::KeySource {
        state_dir: Some(state_dir.to_path_buf()),
        ..Default::default()
    };
    if let Some(p) = a.get("passphrase-file") {
        let text = std::fs::read_to_string(p)
            .map_err(|e| format!("{p}: {e}"))
            .because(Reason::BadInput, "key_file")?;
        src.passphrase = Some(text.trim_end_matches(['\r', '\n']).to_string());
    }
    if let Some(p) = a.get("org-key-file") {
        let raw = std::fs::read(p)
            .map_err(|e| format!("{p}: {e}"))
            .because(Reason::BadInput, "key_file")?;
        let sk: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| {
                ui().lang.pick(
                    format!("{p}: 조직 개인키는 32바이트여야 합니다"),
                    format!("{p}: the organization private key must be 32 bytes"),
                )
            })
            .because(Reason::BadInput, "key_file")?;
        src.org_secret = Some(sk);
    }
    Ok(src)
}

/// 되돌릴 목록을 보였다(`restore --list`) — 회차가 없어도 같다.
const LISTED: End = End::new(Reason::Done, Some("listed"));

/// 되돌릴 수 있는 회차를 늘어놓는다 (`restore --list`).
///
/// **마무리 표가 알려 준 실행 번호를 사람이 옮겨 적어야 했다.** 창을 닫으면 그것을
/// 다시 찾을 길이 없었고, 그러면 오탐을 되돌리는 능력이 함께 사라진다 — 이 도구가
/// 가장 확실하게 잘해야 하는 일이 그것이다.
///
/// **열쇠 없이 읽는다.** 평문 헤더만 보므로(`Sealed::parse`) 실행 번호와 만든 시각은
/// 나오고, 무엇이 들었는지는 나오지 않는다. 그것을 보려면 `restore --run <번호>` 가
/// 열어야 한다.
///
/// 하나가 깨져도 목록 전체를 세우지 않는다. 못 읽은 것은 못 읽었다고 적고 넘어간다 —
/// 깨진 것 하나 때문에 멀쩡한 나머지를 되돌리지 못하면 안 된다.
pub(super) fn list_runs(state_dir: &std::path::Path) -> Result<End, Failure> {
    let lang = ui().lang;
    let d = remedy_sdk::i18n::deco();
    let dir = state_dir.join("quarantine");

    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .and_then(|x| x.to_str())
                .is_some_and(|x| x.eq_ignore_ascii_case("rq"))
        })
        .collect();
    files.sort();

    outln!("{} : {}", lang.t("격리소", "Quarantine"), dir.display());
    if files.is_empty() {
        outln!(
            "{}",
            lang.t(
                // **`격리물` 은 그대로 둔다** (2026-10-28). 짚힌 결함은 `자리` 와
                // 영문 `place` 다. 이 낱말은 고객 화면 넷(이 파일의 '읽지 못한 격리물' 줄 ·
                // 키 안내 줄, `remedy-core` 의 `restore.rs` · `support.rs`)이 함께 쓰므로 여기만
                // 바꾸면 한 개념이 두 이름을 갖는다 — `꾸러미` 때와 같은 함정.
                "되돌릴 수 있는 회차가 없습니다. 이 폴더에 격리물이 하나도 없습니다.",
                "There is no run to undo. This folder holds no quarantine."
            )
        );
        return Ok(LISTED);
    }

    // 새 것이 위로. 되돌리려는 것은 대개 방금 한 치료다. `created` 는 초 단위라
    // 같은 초에 끝난 둘은 순서가 갈리지 않고 파일 이름 순으로 남는다 — 그때는
    // 아래 "되돌리려면" 이 둘 중 하나를 고를 뿐이고, 목록에는 둘 다 보인다.
    let mut rows: Vec<(String, String, String, u64)> = Vec::new();
    let mut unreadable: Vec<String> = Vec::new();
    for p in &files {
        let name = p
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let size = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        match std::fs::read(p).map_err(|e| e.to_string()).and_then(|b| {
            remedy_core::restore::peek(&b)
                .map(|s| (s.header.run_id.clone(), s.header.created.clone()))
                .map_err(|e| e.to_string())
        }) {
            Ok((run_id, created)) => rows.push((created, run_id, name, size)),
            Err(e) => unreadable.push(format!("{name}: {e}")),
        }
    }
    rows.sort_by(|a, b| b.0.cmp(&a.0));

    outln!();
    outln!(
        "{}",
        lang.pick(
            format!("되돌릴 수 있는 회차 {}건", rows.len()),
            format!("{} run(s) can be undone", rows.len())
        )
    );
    for (created, run_id, _, size) in &rows {
        outln!(
            "  {}  {}{}{}",
            remedy_core::report::pretty_time(created),
            run_id,
            d.dot(),
            lang.pick(format!("{size} 바이트"), format!("{size} bytes"))
        );
    }
    if !unreadable.is_empty() {
        errln!();
        for u in &unreadable {
            errln!(
                "  {} {u}",
                lang.t("읽지 못한 격리물:", "unreadable quarantine:")
            );
        }
    }
    if let Some((_, newest, _, _)) = rows.first() {
        outln!();
        // "remedy restore --run" 은 시험과 하네스가 읽는 문구다 — 상태 폴더는 그 뒤에 붙인다.
        let at = state_hint(state_dir)
            .map(|d| format!(" --state-dir {d}"))
            .unwrap_or_default();
        outln!(
            "{} : remedy restore --run {newest}{at}",
            lang.t("되돌리려면", "To undo")
        );
    }
    Ok(LISTED)
}

/// 되돌리기 · 신고 안내에 붙일 상태 폴더 — **기본 자리가 아닐 때만**(2026-11-07 결정 ①).
///
/// 메뉴는 받은 폴더의 `state` 에 쓴다(`menu_state`). 안내가 그 폴더를 빼면 그 줄을 그대로 친
/// 사람은 기본 자리(`%PROGRAMDATA%\remedy` · `/var/lib/remedy`)를 찾다 종료 4 로 끝났다
/// (v1.1.0 실측). 기본이면 `None` — 무인 배포 출력은 한 글자도 바뀌지 않는다(불변식 I1).
/// 경로 글자 밖의 것(공백 · `&` · `;` · `'` · 괄호 · 한글 …)이 들면 따옴표로 감싼다 — 그대로 쳐도
/// PowerShell · cmd · bash 가 한 인자로 읽게.
pub(super) fn state_hint(dir: &std::path::Path) -> Option<String> {
    if dir == remedy_core::restore::default_state_dir() {
        return None;
    }
    let s = dir.display().to_string();
    let plain =
        |c: char| c.is_ascii_alphanumeric() || matches!(c, '/' | '\\' | '.' | '_' | '-' | ':');
    Some(if s.is_empty() || !s.chars().all(plain) {
        format!("\"{s}\"")
    } else {
        s
    })
}

/// 되돌리기 **바로 앞에서** 그 회차를 이어받기 대상에서 뺀다(`remedy_core::restore::close_unfinished`).
///
/// 파괴 도중에 멈춘 회차를 되돌린 뒤 이어받으면 되돌린 대상을 다시 지운다. 닫지 못하면 아무것도 되돌리지 않고
/// 멈춘다 — 잠금은 5(다른 작업이 끝난 뒤 다시), 읽지 못함 · 입출력은 4. `run_id` 는 격리물 머리의 값이다
/// (`vouched` 와 같다).
fn close_before_restoring(state_dir: &std::path::Path, run_id: &str) -> Result<(), Failure> {
    match remedy_core::restore::close_unfinished(state_dir, run_id) {
        Ok(remedy_core::restore::Closing::Closed) => {
            outln!(
                "{}",
                ui().lang.t(
                    "이 작업은 이어서 하기 대상에서 뺐습니다.",
                    "This run was removed from the runs that can be resumed."
                )
            );
            Ok(())
        }
        Ok(_) => Ok(()),
        Err(e) => Err(journal_failure(e)),
    }
}

/// 되돌릴 회차의 저널을 읽거나 닫지 못했다 — 원인은 그 오류가 안다(잠금 5 · 읽지 못함 · 입출력 4).
fn journal_failure(e: remedy_core::restore::CloseError) -> Failure {
    Failure::new(e.reason(), e.detail(), e.to_string())
}

/// `--events` 를 받지 않는 자리 — 이 복원이 읽거나 쓰는 파일 · 폴더(2026-12-15).
///
/// 이벤트 파일은 열 때 비운다. 그 자리가 격리물이면 치료 전 원본의 하나뿐인 사본이, 상태 폴더의 `machine.key` 면 그
/// 폴더의 모든 격리물을 여는 열쇠가, 저널이면 그 회차의 기록이 0 바이트가 된다. 되돌릴 자리면 되돌린 바이트 위에 줄을
/// 덮어쓴다. 그래서 상태 폴더(`--state-dir` · 격리물이 놓인 상태 폴더) 안이면 `events_in_state_dir`, 격리물 · 키 파일 ·
/// 되돌릴 자리(`written` — [`remedy_core::restore::written_places`] · 폴더 항목이면 그 안)이면 `events_same_file` 로
/// 아무것도 바꾸지 않은 4 다. `-`(표준 출력)는 파일을 비우지 않으므로 보지 않는다.
///
/// 격리물이 놓인 폴더는 이름이 `quarantine` 이고 그 위 폴더가 상태 폴더의 꼴(`machine.key` 나 `journal`)일 때만 상태
/// 폴더로 본다 — 넘겨받은 격리물을 사람이 만든 `quarantine` 폴더에 두었으면 그 위는 상태 폴더가 아니다.
pub(super) fn events_place_refused(
    spec: &str,
    container: &std::path::Path,
    state_dir: &std::path::Path,
    plan: &remedy_core::restore::Plan,
    written: &[String],
    a: &Args,
) -> Result<(), Failure> {
    let homes: Vec<std::path::PathBuf> = [Some(state_dir.to_path_buf()), state_home_of(container)]
        .into_iter()
        .flatten()
        .collect();
    let same: Vec<&std::ffi::OsStr> = [
        Some(container.as_os_str()),
        a.get("passphrase-file").map(std::ffi::OsStr::new),
        a.get("org-key-file").map(std::ffi::OsStr::new),
    ]
    .into_iter()
    .flatten()
    .chain(written.iter().map(std::ffi::OsStr::new))
    .collect();
    let within: Vec<&std::path::Path> = plan
        .allowed()
        .filter(|i| i.kind == remedy_sdk::EntryKind::Directory)
        .map(|i| std::path::Path::new(&i.dest))
        .collect();
    match events_place_problem(spec, &homes, &same, &within) {
        None => Ok(()),
        Some("events_in_state_dir") => Err(events_in_state_dir()),
        Some(detail) => Err(Failure::new(
            Reason::BadArguments,
            Some(detail),
            ui().lang.t(
                "--events 에 이 복원이 읽거나 쓰는 파일(격리물 · 키 파일 · 되돌릴 자리)을 주었습니다. \
                 그 파일을 비우거나 덮어쓰게 되므로 아무것도 하지 않았습니다 — 새 파일 경로를 주십시오",
                "--events names a file this restore reads or writes (the quarantine, a key file or a place \
                 being restored). It would be emptied or overwritten, so nothing was done; give a new file path",
            ),
        )),
    }
}

/// 복원 쪽 실패 — 원인과 갈래는 그 오류의 정의 곁에서 온다(`RestoreError::reason`).
fn restore_failure(e: &remedy_core::restore::RestoreError) -> Failure {
    Failure::new(e.reason(), e.detail(), e.to_string())
}

/// 시험용 끊기 — **배포되는 바이너리에는 없다**(`debug_assertions` 가 꺼진 빌드에서는 아무것도 하지 않는 빈 구조다 —
/// `main.rs` 의 `clear_mark` 와 같은 장치다).
///
/// 되돌리기가 항목을 쓸 때마다 `restore_entry` 를 내는지(몰아서 끝에 내지 않는지) 실행 파일 끝에서 재려면 도중에
/// 끊을 자리가 있어야 한다 — `REMEDY_TEST_PANIC_AFTER_ENTRIES=<n>` 이면 항목 n 개를 쓰고 그 줄을 낸 바로 뒤에
/// 패닉한다. 패닉 훅이 7 · `crashed` 로 끝내므로 이벤트 파일에는 그때까지 낸 줄만 남는다.
#[cfg(debug_assertions)]
struct EntryCut {
    after: Option<usize>,
    reported: usize,
}

#[cfg(debug_assertions)]
impl EntryCut {
    fn from_env() -> Self {
        let after = std::env::var("REMEDY_TEST_PANIC_AFTER_ENTRIES")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|n| *n > 0);
        if let Some(n) = after {
            // 조용히 지나가지 않는다 — 무엇이 되돌리기를 끊었는지 남는다.
            errln!(
                "{}",
                ui().lang.pick(
                    format!(
                        "알림: REMEDY_TEST_PANIC_AFTER_ENTRIES 가 항목 {n}개를 쓴 뒤 패닉하게 했습니다 (개발 빌드 전용)"
                    ),
                    format!(
                        "Notice: REMEDY_TEST_PANIC_AFTER_ENTRIES makes this run panic after {n} entr(ies) are \
                         written (development builds only)"
                    ),
                )
            );
        }
        Self { after, reported: 0 }
    }

    /// 항목 하나의 줄을 냈다 — n 번째면 패닉한다.
    fn reported(&mut self, lang: remedy_sdk::i18n::Lang) {
        self.reported += 1;
        if self.after == Some(self.reported) {
            panic!(
                "{}",
                lang.t(
                    "REMEDY_TEST_PANIC_AFTER_ENTRIES: 개발 빌드 전용 패닉 시험",
                    "REMEDY_TEST_PANIC_AFTER_ENTRIES: panic test (development builds only)"
                )
            );
        }
    }
}

#[cfg(not(debug_assertions))]
struct EntryCut;

#[cfg(not(debug_assertions))]
impl EntryCut {
    fn from_env() -> Self {
        Self
    }

    fn reported(&mut self, _lang: remedy_sdk::i18n::Lang) {}
}

/// 격리물이 놓인 **상태 폴더** — [`home_state_dir`] 이 그 위 폴더를 가리키고 그 폴더가 상태 폴더의 꼴(`machine.key` 나
/// `journal`)일 때만이다. 넘겨받은 격리물을 사람이 만든 `quarantine` 폴더에 두었으면 그 위는 상태 폴더가 아니다 —
/// `--events` · `--status-file` 이 받지 않는 자리를 이것으로 넓힌다(2026-12-15).
pub(crate) fn state_home_of(container: &std::path::Path) -> Option<std::path::PathBuf> {
    home_state_dir(container)
        .filter(|h| h.join("machine.key").is_file() || h.join("journal").is_dir())
}

/// 격리물이 놓인 상태 폴더 — `<S>/quarantine/<파일>` 꼴이면 `S` 다. 넘겨받아 다른 자리에 둔 격리물은 `None` 이다.
///
/// 적힌 글자가 아니라 **디스크의 자리**로 본다 — 맨 파일 이름(`quarantine` 폴더 안에서 부름) · 대소문자나 짧은
/// 이름이 다른 폴더(Windows)도 같은 폴더다. 그 폴더 이름도 Windows 에서는 대소문자를 가리지 않는다.
fn home_state_dir(container: &std::path::Path) -> Option<std::path::PathBuf> {
    let full = plain(std::fs::canonicalize(container).ok()?);
    let quarantine = full.parent()?;
    let name = quarantine.file_name()?.to_str()?;
    let named = if cfg!(windows) {
        name.eq_ignore_ascii_case("quarantine")
    } else {
        name == "quarantine"
    };
    if !named {
        return None;
    }
    quarantine.parent().map(std::path::Path::to_path_buf)
}

/// Windows 의 `canonicalize` 가 붙이는 `\\?\` 를 드라이브 경로에서 뗀다 — 그 폴더의 저널 · 잠금 경로가 화면에 그 꼴로
/// 나가지 않게. 그 밖의 꼴(UNC 등)은 그대로 둔다.
fn plain(p: std::path::PathBuf) -> std::path::PathBuf {
    let drive = p
        .to_str()
        .and_then(|s| s.strip_prefix(r"\\?\"))
        .filter(|rest| rest.as_bytes().get(1) == Some(&b':'))
        .map(std::path::PathBuf::from);
    drive.unwrap_or(p)
}

/// 두 경로가 같은 폴더인가 — 둘 다 풀리면 푼 경로로, 아니면 적힌 그대로 견준다.
fn same_dir(a: &std::path::Path, b: &std::path::Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

pub(super) fn cmd_restore(raw: &[String]) -> Result<End, Failure> {
    let a = parse_args(raw)?;
    // **`--dry-run` 은 받지 않는다**(종료 4) — 전에는 읽지 않고 지나가 `restore --run X --dry-run --yes` 가 실제로
    // 복원했다(연동 계약 · 2026-12-13). 미리 보기는 `--yes` 없이 부르는 것이다. 목록(`--list`)과 함께여도 거절한다.
    if a.has("dry-run") {
        return Err(Failure::new(
            Reason::BadArguments,
            Some("restore_dry_run"),
            ui().lang.t(
                "restore 는 --dry-run 을 받지 않습니다. \
                 --yes 없이 부르면 아무것도 쓰지 않고 되돌릴 목록만 보입니다",
                "restore does not take --dry-run. \
                 Without --yes it writes nothing and only lists what would be restored",
            ),
        ));
    }
    // `--run` 은 격리 파일과 회차 로그의 이름이 된다 — 쓰기 전에 모양을 본다(입력 오류 4). `--container` 와 함께여도
    // 본다(로그 이름에 들어간다). 목록(`--list`)은 `--run` 을 읽지 않지만 그 앞에서 본다 — `--dry-run` 처럼 목록과
    // 함께여도 거절해, 꼴 밖의 값이 받아들여진 것으로 읽히지 않게 한다(연동 계약 §2).
    run_shape(&a)?;
    // **목록은 기계를 만지지 않는다.** 회차 로그를 열지 않는 이유가 그것이다 —
    // 읽기만 하는 명령이 로그를 남기면 무엇이 실제로 기계를 고쳤는지가 흐려진다.
    // **`get` 이 아니라 `has` 다.** `get` 은 빈 값을 걸러내므로 값 없는 스위치는
    // 언제나 `None` 이 된다 — `--yes` 가 `has` 를 쓰는 이유와 같다.
    if a.has("list") {
        banner(None);
        return list_runs(&state_dir(&a));
    }
    // 이 호출이 다룬 회차 — `--run` 이면 꼴을 본 지금, `--container` 면 그 머리를 읽은 뒤다.
    if let (None, Some(run)) = (a.get("container"), a.get("run")) {
        crate::status::note_run(run);
    }
    tee::open(
        &state_dir(&a),
        &a.get("run")
            .map(|r| format!("restore-{r}"))
            .unwrap_or_else(|| format!("restore-{}", std::process::id())),
    );
    banner(None);
    let state_dir = a
        .get("state-dir")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(remedy_core::restore::default_state_dir);

    let container_path = match (a.get("container"), a.get("run")) {
        (Some(p), _) => std::path::PathBuf::from(p),
        (None, Some(run)) => remedy_core::restore::container_path(&state_dir, run),
        (None, None) => {
            // **의미를 바꾸지 않는다** — 인자 없는 `restore` 는 지금까지처럼
            // 사용법 오류(4)다. 어디로 가면 되는지만 한 줄 덧붙인다.
            return Err(Failure::new(
                Reason::BadArguments,
                Some("missing_option"),
                ui().lang.t(
                    "--run 이나 --container 중 하나가 필요합니다. \
                     되돌릴 수 있는 회차는 `remedy restore --list` 로 볼 수 있습니다",
                    "either --run or --container is required. \
                     `remedy restore --list` shows the runs that can be undone",
                ),
            ));
        }
    };

    // 읽지 못한 격리물 — `--container` 로 준 파일이면 그 파일이, `--run` 이면 그 회차의 기록이 없다.
    let (missing, detail) = if a.get("container").is_some() {
        (Reason::BadInput, "container_missing")
    } else {
        (Reason::RunNotFound, "no_quarantine")
    };
    let bytes = std::fs::read(&container_path)
        .map_err(|e| format!("{}: {e}", container_path.display()))
        .because(missing, detail)?;
    // 읽은 뒤 깨졌거나 모르는 판인 격리물도 같다 — `--run` 이면 그 회차의 기록을 쓸 수 없는 것이다.
    let via_run = a.get("container").is_none();
    let record = |f: Failure| if via_run { f.of_run_record() } else { f };
    let sealed = remedy_core::restore::peek(&bytes).map_err(|e| record(restore_failure(&e)))?;
    if !via_run {
        crate::status::note_run(&sealed.header.run_id);
    }

    let lang = ui().lang;
    let d = remedy_sdk::i18n::deco();
    let w = 10;
    let pad = remedy_core::report::pad;
    outln!(
        "{} : {}",
        pad(lang.t("격리소", "Quarantine"), w),
        container_path.display()
    );
    outln!(
        "{} : {}",
        pad(lang.t("실행 번호", "Run id"), w),
        sealed.header.run_id
    );
    outln!(
        "{} : {}",
        pad(lang.t("만든 시각", "Created"), w),
        remedy_core::report::pretty_time(&sealed.header.created)
    );
    let keys: Vec<String> = sealed
        .header
        .wraps
        .iter()
        .map(|w| {
            format!(
                "{}({})",
                w.kind.as_str(),
                &w.key_id[..8.min(w.key_id.len())]
            )
        })
        .collect();
    outln!("{} : {}", pad(lang.t("키", "Keys"), w), keys.join(d.dot()));
    if sealed.header.only_local_wrap() {
        // 설계-03 §5 — 격리 시점에 경고해야 하지만, 이미 만들어진 것을 열 때도
        // 같은 사실을 말해 준다.
        // "재설치하면" 은 시험이 읽는 문구다.
        errln!(
            "  {} {}",
            ui().lang.t("주의:", "Note:"),
            // 'wrap' 은 내부 낱말이다 — 받는 사람에게는 무엇으로 열리는지와 언제 못 여는지만
            // 말한다(v1.1.0 적대적 검토).
            ui().lang.t(
                "이 격리물은 이 기계의 키로만 열립니다. 이 기계를 재설치하면 열 수 없으므로, 복원이 필요하면 그 전에 하십시오.",
                "this quarantine opens only with this machine's key. Reinstalling this machine makes it unopenable, so if it needs restoring, do it before that."
            )
        );
    }

    let src = key_source(&a, &state_dir)?;
    let key = remedy_core::restore::unlock(&sealed.header, &src).map_err(|e| {
        Failure::new(
            Reason::BadInput,
            Some("key_mismatch"),
            ui().lang.pick(
                format!(
                    "{e}\n  이 머신의 키로 열리지 않는다면, 다른 머신에서 만든 컨테이너입니다. \
                     --org-key-file 로 열고 --extract-to 로 꺼내십시오"
                ),
                format!(
                    "{e}\n  If this machine's key does not open it, the container was made on another \
                     machine. Open it with --org-key-file and take the files out with --extract-to"
                ),
            ),
        )
    })?;
    // 열쇠로 연 뒤의 실패는 격리물 자체다 — 원인은 복원 오류의 정의 곁에서(글은 격리물 오류 그대로), `--run` 이면
    // 그 회차의 기록이다.
    let opened = sealed.unlock(&key).map_err(|e| {
        record(restore_failure(&remedy_core::restore::RestoreError::from(
            e,
        )))
    })?;

    let protected = remedy_core::restore::default_protected();
    let backend = remedy_core::restore::default_backend();
    let extract_to = a.get("extract-to");
    // **이 기계의 저널이 제자리 복원을 보증한다** (설계-03 §5).
    //
    // 넘겨받은 컨테이너에는 대응하는 저널이 없다 — 그때는 어느 항목도 제자리에 쓰지 않고 `--extract-to` 로만 꺼낸다.
    // 꺼내기는 보증을 묻지 않으므로 저널을 읽지도 않는다 — 읽지 못하는 저널이 꺼내기를 막지 않게.
    let vouched = match extract_to {
        Some(_) => Default::default(),
        None => remedy_core::restore::vouched(&state_dir, &sealed.header.run_id)
            .map_err(journal_failure)?,
    };
    let plan = remedy_core::restore::plan(
        &opened,
        &sealed.header.run_id,
        &backend,
        &remedy_core::restore::Guards {
            protected: &protected,
            vouched: &vouched,
        },
        &a.list("entry"),
        extract_to,
    )
    // 꺼낼 폴더를 막은 것은 가드다(5 · 이슈 #172). 그 밖의 계획 오류(복원할 항목이 없음)는 앞과 같이 사용법 오류다.
    .map_err(|e| restore_failure(&e))?;

    // 그 치료를 낸 룰의 id — 계획이 룰 신원(`plugins`)을 실으면서 찬다(1.37.0 까지의 격리물은 비어 있다). 비어
    // 있으면 줄을 빼야 한다 — 꼬리표 뒤가 빈 화면을 실측했다. 꼬리표는 받는 사람의 말로 '검사 항목' 이다(고르는
    // 화면의 *검사 항목 N개* 와 같은 낱말 — '플러그인' 이 아니다).
    if !plan.plugin_id.trim().is_empty() {
        outln!(
            "{} : {}",
            pad(lang.t("검사 항목", "Check item"), w),
            plan.plugin_id
        );
    }
    if let Some(t) = &plan.threat {
        outln!("{} : {t}", pad(lang.t("위협", "Threat"), w));
    }
    if let Some(d) = extract_to {
        outln!(
            "{}",
            lang.pick(
                format!("꺼내기 모드입니다. 원본 자리가 아니라 {d} 로 꺼냅니다."),
                format!("Extract mode: items go to {d}, not to their original place.")
            )
        );
        outln!(
            "  {}",
            lang.t(
                "제자리 복원은 원래 머신에서만 보장됩니다.",
                "In-place restore is only guaranteed on the original machine."
            )
        );
    }
    outln!();

    outln!(
        "{}",
        lang.pick(
            format!(
                "복원할 항목 {}건{}{} 바이트",
                plan.allowed().count(),
                d.dot(),
                plan.total_bytes()
            ),
            format!(
                "{} item(s) to restore{}{} bytes",
                plan.allowed().count(),
                d.dot(),
                plan.total_bytes()
            )
        )
    );
    for i in plan.allowed() {
        outln!("  [{}] {}", i.id, i.dest);
        for l in &i.report.lost {
            outln!(
                "        {}  {}: {}",
                lang.t("복원 불가", "not restorable"),
                l.item,
                l.reason
            );
        }
    }

    // 여유 공간. **부족하면 시작하지 않는다** (설계-00 §5-2).
    for s in &plan.space {
        outln!(
            "  {} {}  {} {}{}{} {}",
            lang.t("볼륨", "Volume"),
            s.volume,
            lang.t("필요", "needs"),
            s.need,
            d.dot(),
            lang.t("여유", "free"),
            s.space.describe()
        );
    }
    let short = plan.out_of_space();
    if !short.is_empty() {
        errln!();
        for s in &short {
            errln!(
                "  {} {} {}: {} {}{}{} {}",
                lang.t("주의:", "Note:"),
                lang.t(
                    "여유 공간이 부족합니다. 볼륨",
                    "not enough free space. Volume"
                ),
                s.volume,
                lang.t("필요", "needs"),
                s.need,
                d.dot(),
                lang.t("여유", "free"),
                s.space.describe()
            );
        }
        errln!(
            "  {}",
            lang.t("아무것도 쓰지 않았습니다.", "Nothing was written.")
        );
        return Ok(End::new(Reason::RestoreBlocked, Some("no_space")));
    }
    for s in plan.space_unknown() {
        // 부족한 것과 모르는 것은 다른 사실이다. 뭉개면 "확인했다" 가 거짓이 된다.
        errln!(
            "  {} {} {}",
            ui().lang.t("주의:", "Note:"),
            ui().lang.t(
                "여유 공간을 확인하지 못했습니다. 볼륨",
                "free space could not be checked. Volume"
            ),
            s.volume
        );
    }

    let blocked: Vec<_> = plan.blocked().collect();
    if !blocked.is_empty() {
        errln!();
        errln!(
            "{}",
            lang.pick(
                format!("가드가 막은 항목 {}건:", blocked.len()),
                format!("{} item(s) held back by the guard:", blocked.len())
            )
        );
        for i in &blocked {
            errln!("  [{}] {}", i.id, i.dest);
            errln!("        {}", i.blocked.as_deref().unwrap_or(""));
        }
        errln!();
        // 끝 줄은 막은 까닭을 따른다 — 지우는 중인 서비스는 다시 시작하면 풀리고, 보호 대상은 풀리지 않는다. 링크
        // 가드가 막은 항목은 보호 대상이 아니다(이슈 #172) — 섞이면 까닭마다 한 줄이다.
        if blocked.iter().any(|i| !i.restart_first && !i.by_link) {
            errln!(
                "  {} {}",
                lang.t("주의:", "Note:"),
                lang.t(
                    "복원도 쓰기입니다. 보호 대상이나 이 컴퓨터에 치료 기록이 없는 자리에는 쓰지 않습니다.",
                    "restore is also a write; it leaves alone protected targets and places this computer has no cleanup record of."
                )
            );
        }
        // 기록에 항목이 없는 까닭이 남의 격리물이 아니라 이 컴퓨터의 중단일 때 — 위의 안내(`--state-dir` · 꺼내기)로는 풀 것이
        // 없다.
        if remedy_core::restore::stopped_before_any_change(&state_dir, &sealed.header.run_id) {
            errln!(
                "  {} {}",
                lang.t("주의:", "Note:"),
                lang.t(
                    "이 작업의 기록은 파일을 담는 단계에서 끝나 있습니다. 그때까지 이 컴퓨터에서 바뀐 것은 없습니다.",
                    "the record of this run ends while it was still taking copies; up to then nothing had been changed on this computer."
                )
            );
        }
        if blocked.iter().any(|i| i.by_link) {
            errln!(
                "  {} {}",
                lang.t("주의:", "Note:"),
                lang.t(
                    "복원도 쓰기입니다. 링크를 따라 다른 자리에 쓰지 않습니다.",
                    "restore is also a write; it does not write through a link to another place."
                )
            );
        }
        if blocked.iter().any(|i| i.restart_first) {
            errln!(
                "  {} {}",
                lang.t("주의:", "Note:"),
                lang.t(
                    "PC 를 다시 시작한 뒤 다시 복원하십시오. 아무것도 쓰지 않았습니다.",
                    "restart the PC, then restore again. Nothing was written."
                )
            );
        }
        // 갈래는 위 줄의 차례로 첫 까닭이다 — 보호 대상 · 링크 · 다시 시작 먼저.
        let why = if blocked.iter().any(|i| !i.restart_first && !i.by_link) {
            "protected"
        } else if blocked.iter().any(|i| i.by_link) {
            "link"
        } else {
            "restart_first"
        };
        return Ok(End::new(Reason::RestoreBlocked, Some(why)));
    }

    if !a.has("yes") {
        // 메뉴 세션이면 곧이어 메뉴가 묻는다(`confirm_restore`) — *"--yes 를 붙여 다시
        // 부르십시오"* 는 칠 자리가 없는 사람에게 틀린 안내였다('전' 이미지 2026-11-05 ·
        // 두 문장이 어긋났다). 명령줄 호출의 화면은 그대로다(시연 대본).
        if !term::in_session() {
            outln!();
            outln!(
                "{}",
                lang.t(
                    "아무것도 하지 않았습니다. 위 목록을 확인하고 --yes 를 붙여 다시 부르십시오.",
                    "Nothing was done. Check the list above and run again with --yes."
                )
            );
        }
        return Ok(End::new(Reason::NotApproved, Some("list_only")));
    }

    // **이벤트 파일은 되돌리기에 들어갈 때 연다**(2026-12-15 · 연동 계약 §2) — 목록 · 가드 · 여유 공간 · 승인을 지난
    // 뒤, 회차를 닫기 앞이다. 그 전에 끝난 호출(미리 보기 2 · 가드 5 · 4)은 파일을 만들지도 비우지도 않는다 — `run` 과
    // 같은 규칙이다. 열지 못하면 아무것도 바꾸지 않은 4 다.
    let sink = match a.get("events") {
        Some(spec) => {
            let written = remedy_core::restore::written_places(&plan, &opened);
            events_place_refused(spec, &container_path, &state_dir, &plan, &written, &a)?;
            Some(NdjsonSink::open(spec).because(Reason::OutputUnwritable, "events_file")?)
        }
        None => None,
    };
    let emit = |e: &remedy_core::apply::Event<'_>| {
        if let Some(s) = &sink {
            remedy_core::apply::Progress::emit(s, e);
        }
    };
    emit(&remedy_core::apply::Event::RestoreStarted {
        run_id: &sealed.header.run_id,
        items: plan.allowed().count(),
    });

    outln!();
    // 제자리로 되돌리면 **그 회차를 이어받지 않는다** — 쓰기 바로 앞에서 끝나지 않은 저널을 닫는다. 꺼내기는 제자리를
    // 바꾸지 않으므로 닫지 않는다.
    if extract_to.is_none() {
        close_before_restoring(&state_dir, &sealed.header.run_id)?;
        // 격리물이 다른 상태 폴더(`<S>/quarantine/<파일>`)에 놓였으면 그 폴더의 회차도 닫는다 — `--state-dir` 를 빠뜨리고
        // `--container` 로 되돌리면 S 의 메뉴 · `resume --state-dir <S>` 가 되돌린 대상을 다시 지운다.
        if let Some(home) = home_state_dir(&container_path).filter(|h| !same_dir(h, &state_dir)) {
            close_before_restoring(&home, &sealed.header.run_id)?;
        }
    }
    // 항목마다의 줄은 쓸 때마다 낸다 — 도중에 끊겨도 어느 항목을 썼는지 남는다(차례는 쓴 차례다).
    let mut cut = EntryCut::from_env();
    let outcomes =
        remedy_core::restore::apply_reporting(&plan, &opened, &key, &backend, &mut |o| {
            let (outcome, error) = match &o.result {
                Ok(_) => ("done", None),
                Err(e) => ("failed", Some(e.as_str())),
            };
            emit(&remedy_core::apply::Event::RestoreEntry {
                id: &o.id,
                dest: &o.dest,
                outcome,
                error,
            });
            cut.reported(lang);
        })
        .map_err(|e| restore_failure(&e))?;
    let mut failed = 0;
    for o in &outcomes {
        match &o.result {
            Ok(r) => {
                // 레지스트리 값처럼 되살린 속성이 없는 항목은 괄호를 열지 않는다 —
                // 앞서는 `복원 [e0] …Locust  ()` 처럼 빈 괄호가 남았다 (2026-09-07).
                if r.restored.is_empty() {
                    outln!("  {} [{}] {}", lang.t("복원", "restored"), o.id, o.dest)
                } else {
                    outln!(
                        "  {} [{}] {}  ({})",
                        lang.t("복원", "restored"),
                        o.id,
                        o.dest,
                        r.restored.join(d.dot())
                    )
                }
                // 계획이 되돌린다고 했는데 못 된 것 — 계획 쪽 줄과 같은 꼴이다. 본문은 돌아왔으므로 종료 코드는
                // 그대로다(이슈 #172 ①).
                let missed = plan
                    .items
                    .iter()
                    .find(|i| i.id == o.id)
                    .map(|i| remedy_core::restore::missed(&i.report, r))
                    .unwrap_or_default();
                for l in missed {
                    outln!(
                        "        {}  {}: {}",
                        lang.t("복원 불가", "not restorable"),
                        l.item,
                        l.reason
                    );
                }
            }
            Err(e) => {
                failed += 1;
                errln!("  {} [{}] {}  {e}", lang.t("실패", "FAILED"), o.id, o.dest);
            }
        }
    }
    emit(&remedy_core::apply::Event::RestoreFinished {
        done: outcomes.len() - failed,
        failed,
    });

    if failed > 0 {
        errln!(
            "\n{}",
            lang.pick(
                format!("{failed}건이 실패했습니다. 나머지는 복원됐습니다."),
                format!("{failed} item(s) failed. The rest were restored.")
            )
        );
        return Ok(End::new(Reason::Partial, None));
    }
    // 치료 화면과 같은 마무리 표.
    outln!();
    outln!("{}", d.rule());
    outln!(
        " {} : {}",
        pad(lang.t("결과", "Result"), w),
        lang.pick(
            format!("{}건 복원 완료.", outcomes.len()),
            format!("{} item(s) restored.", outcomes.len())
        )
    );
    outln!("{}", d.rule());
    outln!(" {}", remedy_core::report::brand::copyright());
    Ok(End::new(Reason::Done, None))
}
