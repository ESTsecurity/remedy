//! 한 번의 검사(룰 여럿) 동안 같은 걷기를 다시 하지 않게 하는 기억.
//!
//! 메뉴의 빠른 · 정밀 검사는 룰마다 `collect_declared` 가 새 백엔드로 처음부터 수집한다. 같은 뿌리를 걷는 룰이
//! 여럿이면 그 걷기가 룰 수만큼 되풀이된다 — 합성 200개의 따뜻한 회차에서 같은 루트를 다시 걷는 몫이 룰 시간 합의
//! 68 ~ 71% 였다(규모 시험대 진단 · 2026-12-12). 검사 고리가 이 값을 하나 만들어 룰마다 빌려 주면, 그 고리 안에서는
//! 같은 걷기를 한 번만 하고 다음부터는 기억에서 꺼낸다.
//!
//! **기억하는 것은 걷기 결과뿐이다**(`walk` · `walk_files` · `subdirs`). 파일 본문(`read_file` · `read_stream` ·
//! `read_range`)은 기억하지 않는다 — 몫이 작고(같은 회차의 1.5 ~ 2%), 파일 하나가 32 MiB 까지이며, /proc · /sys ·
//! RPM WAL 같은 살아 있는 값이 그 길로 지나간다. 레지스트리 · 프로세스 · 환경 · 뿌리 펴기도 그대로 넘긴다.
//!
//! **치료 쪽으로 새지 않는다.** 이 값은 인자로만 건너간다 — 치료 · 다시 검사(`verify`) · 치료 뒤 검사의 함수에는 이
//! 인자가 없거나 `None` 을 넘겨 늘 새로 읽는다(`pipeline::scan_with_rules` 의 `memo`). 값을 만드는 자리는 메뉴의 검사
//! 고리(`remedy-cli` 의 `scan_all`) 하나이고, 그 고리의 지역 값이라 고리가 끝나면 버려진다.
//!
//! **같은 답을 주는 조건** — 잘리지 않은 결과만 담고, 요청 상한이 그 항목 수 이상일 때만 꺼낸다. 걷기 셋
//! (`remedy-platform` 의 `local.rs`)은 센 항목을 넣기 직전에 `out.len() >= limit` 이면 잘라서, 잘리지 않은 N 항목
//! 결과는 상한이 N 이상인 어느 호출과도 같다. 예외는 글롭 뿌리(`…\*.js`)의 `walk_files` 다 — 글롭에 맞는 파일을
//! 모두 상한에 센 뒤 이름으로 거르므로, 남은 항목 수로는 잘림을 다시 만들 수 없다. 그 결과는 담지 않는다. 뿌리는
//! 받은 문자열 그대로 열쇠로 쓴다 — 그 표기가 기록 경로의 접두가 되므로, 정규화한 열쇠로 꺼내면 새로 걸었을 때와
//! 다른 경로 문자열을 돌려줄 수 있다. 오류는 기억하지 않는다(`PlatformError` 는 복제할 수 없고, 첫 실패를 검사
//! 내내 고정하지 않는다). 걷기 안의 접근 거부(`denied`)는 결과의 일부로 함께 담는다 — 항목과 같은 한 장면이고,
//! 늘 거부가 있는 뿌리(관리자도 열지 못하는 `C:\Program Files\WindowsApps` 등)를 빼면 기억이 맞을 자리가 없다.
//!
//! 기억한 항목의 합은 [`MEMO_CAP_ENTRIES`] 까지다 — 넘게 되는 결과는 담지 않고 그대로 넘긴다.

use std::collections::HashMap;
use std::sync::Mutex;

use remedy_platform::read::{
    EnvRead, ExpandRoots, FsRead, ProcessRead, RawProcess, RegValue, RegistryRead, RootExpansion,
    Seen, WalkResult,
};
use remedy_platform::PlatformError;

/// 기억한 걷기 항목의 합 상한. 항목 하나는 경로 · 시각 문자열을 들어 약 300 B 로 어림한다(미측정) — 약 60 MB.
/// 이름으로 거른 걷기(`walk_files`)는 맞는 파일만 담아 작고, 이름 없이 큰 뿌리를 걷는 결과(Program Files 는
/// 약 72만 항목)는 이 상한에 걸려 기억하지 않는다.
pub const MEMO_CAP_ENTRIES: usize = 200_000;

/// 같은 답을 주는 호출의 열쇠 — 메서드와 그 인자(상한 빼고 · 위 모듈 설명).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Key {
    Walk(String),
    Files {
        root: String,
        names: Vec<String>,
        one_device: bool,
    },
    Subdirs(String),
}

struct Stored {
    result: WalkResult,
    /// 처음 걸을 때 진행 계수기가 오른 만큼. 꺼낼 때 다시 세어 심장박동의 분모(`progress::root_walked` —
    /// 그 뿌리의 항목 − 폴더)가 기억이 없을 때와 같게 한다. 세지 않으면 분모가 0(= '아직 걷는 중')으로 남는다.
    entries_seen: usize,
    dirs_seen: usize,
}

#[derive(Default)]
struct State {
    map: HashMap<Key, Stored>,
    held: usize,
}

/// 한 번의 검사 동안의 걷기 기억. 검사 고리(메뉴의 빠른 · 정밀 검사)가 하나 만들어 룰마다 빌려 주고, 고리가
/// 끝나면 버린다.
#[derive(Default)]
pub struct ScanMemo {
    state: Mutex<State>,
}

impl ScanMemo {
    pub fn new() -> Self {
        Self::default()
    }

    fn through(
        &self,
        key: Key,
        limit: usize,
        root: &str,
        walk: impl FnOnce() -> Result<WalkResult, PlatformError>,
    ) -> Result<WalkResult, PlatformError> {
        if let Some((result, entries, dirs)) = self.lookup(&key, limit) {
            replay(root, entries, dirs);
            return Ok(result);
        }
        let before = remedy_platform::progress::snapshot();
        let result = walk()?;
        let after = remedy_platform::progress::snapshot();
        self.store(
            key,
            &result,
            after.entries.saturating_sub(before.entries),
            after.dirs.saturating_sub(before.dirs),
        );
        Ok(result)
    }

    fn lookup(&self, key: &Key, limit: usize) -> Option<(WalkResult, usize, usize)> {
        let st = self.state.lock().ok()?;
        let s = st.map.get(key)?;
        (limit >= s.result.entries.len()).then(|| (copy(&s.result), s.entries_seen, s.dirs_seen))
    }

    fn store(&self, key: Key, result: &WalkResult, entries_seen: usize, dirs_seen: usize) {
        if result.truncated {
            return;
        }
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        let n = result.entries.len();
        if st.held.saturating_add(n) > MEMO_CAP_ENTRIES || st.map.contains_key(&key) {
            return;
        }
        st.held += n;
        st.map.insert(
            key,
            Stored {
                result: copy(result),
                entries_seen,
                dirs_seen,
            },
        );
    }
}

/// `WalkResult` 는 `Clone` 이 없다 — 칸마다 복제한다(칸이 늘면 이 구조체 식이 컴파일되지 않아 드러난다).
fn copy(w: &WalkResult) -> WalkResult {
    WalkResult {
        entries: w.entries.clone(),
        truncated: w.truncated,
        denied: w.denied,
        denied_paths: w.denied_paths.clone(),
    }
}

fn replay(root: &str, entries: usize, dirs: usize) {
    for _ in 0..dirs {
        remedy_platform::progress::enter_dir(root);
    }
    for _ in 0..entries {
        remedy_platform::progress::tick_entry();
    }
}

/// 백엔드를 감싸 걷기만 기억하고 나머지는 그대로 넘긴다.
///
/// **기본 구현이 있는 메서드도 모두 안쪽으로 넘긴다.** 넘기지 않으면 기본 구현으로 떨어져 뜻이 오류 없이 바뀐다 —
/// `walk_files` 는 '걷은 뒤 거르기' 가 되어 폴더까지 상한에 세고, `read_range` 는 파일을 통째로 읽으며, Windows 의
/// `profile_of` · `own_sid` 는 `None` 이 되고, `processes_without_modules` 는 모듈 목록까지 연다.
pub(crate) struct Memoized<'m, P> {
    inner: P,
    memo: &'m ScanMemo,
}

impl<'m, P> Memoized<'m, P> {
    pub(crate) fn new(inner: P, memo: &'m ScanMemo) -> Self {
        Self { inner, memo }
    }
}

impl<P: FsRead> FsRead for Memoized<'_, P> {
    fn walk(&self, root: &str, limit: usize) -> Result<WalkResult, PlatformError> {
        self.memo
            .through(Key::Walk(root.to_string()), limit, root, || {
                self.inner.walk(root, limit)
            })
    }

    fn walk_files(
        &self,
        root: &str,
        limit: usize,
        names: &[String],
        one_device: bool,
    ) -> Result<WalkResult, PlatformError> {
        // 글롭 뿌리는 거르기 전 수로 잘림을 정해(`local::walk_files` 의 글롭 갈래) 기억과 견줄 수가 없다(위 설명).
        if remedy_sdk::normalize::glob_root(root).is_some() {
            return self.inner.walk_files(root, limit, names, one_device);
        }
        let key = Key::Files {
            root: root.to_string(),
            names: names.to_vec(),
            one_device,
        };
        self.memo.through(key, limit, root, || {
            self.inner.walk_files(root, limit, names, one_device)
        })
    }

    fn subdirs(&self, dir: &str, limit: usize) -> Result<WalkResult, PlatformError> {
        self.memo
            .through(Key::Subdirs(dir.to_string()), limit, dir, || {
                self.inner.subdirs(dir, limit)
            })
    }

    fn read_file(&self, path: &str, max: u64) -> Result<Option<Vec<u8>>, PlatformError> {
        self.inner.read_file(path, max)
    }

    fn read_stream(
        &self,
        path: &str,
        max: u64,
        sink: &mut dyn FnMut(&[u8]),
    ) -> Result<bool, PlatformError> {
        self.inner.read_stream(path, max, sink)
    }

    fn read_range(
        &self,
        path: &str,
        offset: u64,
        len: usize,
    ) -> Result<(u64, Vec<u8>), PlatformError> {
        self.inner.read_range(path, offset, len)
    }

    fn look(&self, path: &str) -> Seen {
        self.inner.look(path)
    }

    fn exists(&self, path: &str) -> bool {
        self.inner.exists(path)
    }
}

impl<P: RegistryRead> RegistryRead for Memoized<'_, P> {
    fn value(&self, key: &str, name: &str) -> Result<Option<RegValue>, PlatformError> {
        self.inner.value(key, name)
    }

    fn subkeys(&self, key: &str) -> Result<Vec<String>, PlatformError> {
        self.inner.subkeys(key)
    }

    fn values(&self, key: &str) -> Result<Vec<(String, RegValue)>, PlatformError> {
        self.inner.values(key)
    }

    fn key_exists(&self, key: &str) -> bool {
        self.inner.key_exists(key)
    }
}

impl<P: ProcessRead> ProcessRead for Memoized<'_, P> {
    fn processes(&self) -> Result<Vec<RawProcess>, PlatformError> {
        self.inner.processes()
    }

    fn processes_without_modules(&self) -> Result<Vec<RawProcess>, PlatformError> {
        self.inner.processes_without_modules()
    }
}

impl<P: EnvRead> EnvRead for Memoized<'_, P> {
    fn expand(&self, s: &str) -> String {
        self.inner.expand(s)
    }

    fn profile_of(&self, principal: &str) -> Option<String> {
        self.inner.profile_of(principal)
    }

    fn own_sid(&self) -> Option<String> {
        self.inner.own_sid()
    }
}

impl<P: ExpandRoots> ExpandRoots for Memoized<'_, P> {
    fn expand_roots(&self, root: &str, allow_removable: bool) -> RootExpansion {
        self.inner.expand_roots(root, allow_removable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use remedy_platform::read::FsEntry;
    use std::cell::Cell;

    /// 메서드마다 부른 수를 세고, 기본 구현과 다른 표지 값을 돌려주는 가짜. 표지가 달라야 '안쪽으로 넘겼는가' 를
    /// 가를 수 있다 — 기본 구현과 같은 답을 내는 가짜로는 넘기지 않은 메서드를 잡지 못한다.
    #[derive(Default)]
    struct Fake {
        walks: Cell<usize>,
        files: Cell<usize>,
        subs: Cell<usize>,
        /// 걷기가 돌려줄 항목 수.
        n: Cell<usize>,
        truncated: Cell<bool>,
        fail: Cell<bool>,
    }

    fn entries(tag: &str, n: usize) -> Vec<FsEntry> {
        (0..n)
            .map(|i| FsEntry {
                path: format!("{tag}{i}"),
                is_dir: false,
                is_reparse: false,
                size: 1,
                mtime: "2026-12-12T00:00:00Z".into(),
                ctime: None,
                mode: None,
            })
            .collect()
    }

    impl Fake {
        fn result(&self, tag: &str) -> Result<WalkResult, PlatformError> {
            if self.fail.get() {
                return Err(PlatformError::Unsupported("fail"));
            }
            Ok(WalkResult {
                entries: entries(tag, self.n.get()),
                truncated: self.truncated.get(),
                denied: 2,
                denied_paths: vec![format!("{tag}-denied")],
            })
        }
    }

    impl FsRead for Fake {
        fn walk(&self, _root: &str, _limit: usize) -> Result<WalkResult, PlatformError> {
            self.walks.set(self.walks.get() + 1);
            self.result("w")
        }
        fn walk_files(
            &self,
            _root: &str,
            _limit: usize,
            _names: &[String],
            _one_device: bool,
        ) -> Result<WalkResult, PlatformError> {
            self.files.set(self.files.get() + 1);
            self.result("f")
        }
        fn subdirs(&self, _dir: &str, _limit: usize) -> Result<WalkResult, PlatformError> {
            self.subs.set(self.subs.get() + 1);
            self.result("s")
        }
        fn read_file(&self, _path: &str, _max: u64) -> Result<Option<Vec<u8>>, PlatformError> {
            Ok(Some(b"read_file".to_vec()))
        }
        fn read_stream(
            &self,
            _path: &str,
            _max: u64,
            sink: &mut dyn FnMut(&[u8]),
        ) -> Result<bool, PlatformError> {
            sink(b"read_stream");
            Ok(false)
        }
        fn read_range(
            &self,
            _path: &str,
            _offset: u64,
            _len: usize,
        ) -> Result<(u64, Vec<u8>), PlatformError> {
            Ok((77, b"read_range".to_vec()))
        }
        fn look(&self, _path: &str) -> Seen {
            Seen::Locked
        }
        // 기본 구현은 `look == Present` 라 거짓이다 — 넘겼으면 참이 온다.
        fn exists(&self, _path: &str) -> bool {
            true
        }
    }

    impl RegistryRead for Fake {
        fn value(&self, _key: &str, _name: &str) -> Result<Option<RegValue>, PlatformError> {
            Ok(Some(RegValue::Dword(7)))
        }
        fn subkeys(&self, _key: &str) -> Result<Vec<String>, PlatformError> {
            Ok(vec!["sub".into()])
        }
        fn values(&self, _key: &str) -> Result<Vec<(String, RegValue)>, PlatformError> {
            Ok(vec![("v".into(), RegValue::Str("x".into()))])
        }
        fn key_exists(&self, _key: &str) -> bool {
            true
        }
    }

    impl ProcessRead for Fake {
        fn processes(&self) -> Result<Vec<RawProcess>, PlatformError> {
            Ok(Vec::new())
        }
        // 기본 구현은 `processes()` 라 Ok 다 — 넘겼으면 이 오류가 온다.
        fn processes_without_modules(&self) -> Result<Vec<RawProcess>, PlatformError> {
            Err(PlatformError::Unsupported("without-modules"))
        }
    }

    impl EnvRead for Fake {
        fn expand(&self, s: &str) -> String {
            format!("<{s}>")
        }
        fn profile_of(&self, principal: &str) -> Option<String> {
            Some(format!("profile:{principal}"))
        }
        fn own_sid(&self) -> Option<String> {
            Some("S-1-5-18".into())
        }
    }

    impl ExpandRoots for Fake {
        fn expand_roots(&self, root: &str, _allow_removable: bool) -> RootExpansion {
            RootExpansion {
                roots: vec![format!("{root}!")],
                notes: vec!["note".into()],
                ..Default::default()
            }
        }
    }

    fn fake(n: usize) -> Fake {
        let f = Fake::default();
        f.n.set(n);
        f
    }

    fn same(a: &WalkResult, b: &WalkResult) -> bool {
        a.entries == b.entries
            && a.truncated == b.truncated
            && a.denied == b.denied
            && a.denied_paths == b.denied_paths
    }

    #[test]
    fn the_same_walk_is_served_from_memory_with_the_same_answer() {
        let memo = ScanMemo::new();
        let m = Memoized::new(fake(3), &memo);
        let first = m.walk("C:\\Program Files", 500_000).unwrap();
        let second = m.walk("C:\\Program Files", 500_000).unwrap();
        assert_eq!(m.inner.walks.get(), 1, "같은 걷기를 다시 했다");
        assert!(same(&first, &second), "기억이 다른 답을 냈다");
        assert_eq!((second.entries.len(), second.denied), (3, 2));
        assert_eq!(second.denied_paths, vec!["w-denied".to_string()]);

        let names = vec!["java.exe".to_string(), "release".to_string()];
        m.walk_files("C:\\Program Files", 500_000, &names, false)
            .unwrap();
        m.walk_files("C:\\Program Files", 400_000, &names, false)
            .unwrap();
        assert_eq!(m.inner.files.get(), 1, "같은 이름 걷기를 다시 했다");
        m.subdirs("/home", 500_000).unwrap();
        m.subdirs("/home", 500_000).unwrap();
        assert_eq!(m.inner.subs.get(), 1, "같은 폴더 목록을 다시 열었다");
    }

    #[test]
    fn a_different_call_is_not_served_from_memory() {
        let memo = ScanMemo::new();
        let m = Memoized::new(fake(3), &memo);
        let a = vec!["java.exe".to_string()];
        let b = vec!["php.exe".to_string()];
        m.walk_files("C:\\Program Files", 500_000, &a, false)
            .unwrap();
        m.walk_files("C:\\Program Files", 500_000, &b, false)
            .unwrap();
        m.walk_files("C:\\Program Files", 500_000, &a, true)
            .unwrap();
        m.walk_files("C:\\Program Files (x86)", 500_000, &a, false)
            .unwrap();
        // 표기가 다른 뿌리는 다른 열쇠다 — 그 표기가 기록 경로의 접두가 된다.
        m.walk_files("c:\\program files", 500_000, &a, false)
            .unwrap();
        assert_eq!(m.inner.files.get(), 5);
        // 메서드가 다르면 같은 뿌리라도 다른 호출이다.
        m.walk("C:\\Program Files", 500_000).unwrap();
        m.subdirs("C:\\Program Files", 500_000).unwrap();
        assert_eq!((m.inner.walks.get(), m.inner.subs.get()), (1, 1));
    }

    #[test]
    fn a_name_filtered_walk_of_a_glob_root_is_not_remembered() {
        // 글롭 뿌리의 walk_files 는 글롭에 맞는 파일을 모두 상한에 센 뒤 이름으로 거른다 — 남은 항목 수로는 잘림을
        // 다시 만들 수 없어, 작은 상한에 '잘리지 않음' 을 줄 수 있다. 그래서 담지 않는다.
        let memo = ScanMemo::new();
        let m = Memoized::new(fake(1), &memo);
        let names = vec!["a.js".to_string()];
        for root in ["C:\\Users\\u\\AppData\\Local\\Temp\\*.js", "/tmp/*.sh"] {
            m.walk_files(root, 500_000, &names, false).unwrap();
            m.walk_files(root, 500_000, &names, false).unwrap();
        }
        assert_eq!(
            m.inner.files.get(),
            4,
            "글롭 뿌리의 이름 거르기 걷기를 기억했다"
        );
        // 글롭 뿌리라도 거르기 없는 walk 는 센 것과 담은 것이 같아 기억해도 된다.
        m.walk("/tmp/*.sh", 500_000).unwrap();
        m.walk("/tmp/*.sh", 500_000).unwrap();
        assert_eq!(m.inner.walks.get(), 1);
    }

    #[test]
    fn a_smaller_limit_than_the_stored_answer_walks_again() {
        let memo = ScanMemo::new();
        let m = Memoized::new(fake(5), &memo);
        m.walk("/etc", 500_000).unwrap();
        m.walk("/etc", 5).unwrap();
        assert_eq!(m.inner.walks.get(), 1, "상한 5 는 항목 5개의 답과 같다");
        m.walk("/etc", 4).unwrap();
        assert_eq!(
            m.inner.walks.get(),
            2,
            "작은 상한에 큰 답을 줬다 — 새로 걸었다면 잘렸다"
        );
    }

    #[test]
    fn errors_and_truncated_answers_are_not_remembered() {
        let memo = ScanMemo::new();
        let m = Memoized::new(fake(3), &memo);
        m.inner.fail.set(true);
        assert!(m.walk("/etc", 500_000).is_err());
        m.inner.fail.set(false);
        assert!(m.walk("/etc", 500_000).is_ok(), "첫 실패를 기억했다");
        assert_eq!(m.inner.walks.get(), 2);

        m.inner.truncated.set(true);
        m.walk("/var", 500_000).unwrap();
        m.walk("/var", 500_000).unwrap();
        assert_eq!(m.inner.walks.get(), 4, "잘린 답을 기억했다");
    }

    #[test]
    fn answers_past_the_cap_are_passed_through_not_remembered() {
        let memo = ScanMemo::new();
        let m = Memoized::new(fake(MEMO_CAP_ENTRIES), &memo);
        m.walk("/a", usize::MAX).unwrap();
        m.walk("/a", usize::MAX).unwrap();
        assert_eq!(m.inner.walks.get(), 1, "상한에 꼭 맞는 답은 담는다");
        m.inner.n.set(1);
        m.walk("/b", usize::MAX).unwrap();
        m.walk("/b", usize::MAX).unwrap();
        assert_eq!(m.inner.walks.get(), 3, "상한을 넘게 담았다");
        assert_eq!(memo.state.lock().unwrap().held, MEMO_CAP_ENTRIES);
    }

    #[test]
    fn a_new_memo_remembers_nothing() {
        let first = ScanMemo::new();
        let m = Memoized::new(fake(3), &first);
        m.walk("/etc", 500_000).unwrap();
        m.walk("/etc", 500_000).unwrap();
        let backend = m.inner;
        drop(first);
        let second = ScanMemo::new();
        let m = Memoized::new(backend, &second);
        m.walk("/etc", 500_000).unwrap();
        assert_eq!(m.inner.walks.get(), 2, "버린 기억이 새 검사로 건너왔다");
    }

    #[test]
    fn everything_else_goes_straight_to_the_inner_backend() {
        let memo = ScanMemo::new();
        let m = Memoized::new(fake(1), &memo);
        assert_eq!(m.read_file("p", 9).unwrap(), Some(b"read_file".to_vec()));
        let mut got = Vec::new();
        assert!(!m
            .read_stream("p", 9, &mut |b| got.extend_from_slice(b))
            .unwrap());
        assert_eq!(got, b"read_stream");
        assert_eq!(
            m.read_range("p", 0, 4).unwrap(),
            (77, b"read_range".to_vec())
        );
        assert_eq!(m.look("p"), Seen::Locked);
        assert!(
            m.exists("p"),
            "exists 가 기본 구현(look == Present)으로 떨어졌다"
        );
        assert_eq!(m.value("k", "n").unwrap(), Some(RegValue::Dword(7)));
        assert_eq!(m.subkeys("k").unwrap(), vec!["sub".to_string()]);
        assert_eq!(m.values("k").unwrap().len(), 1);
        assert!(m.key_exists("k"));
        assert!(m.processes().unwrap().is_empty());
        assert!(
            m.processes_without_modules().is_err(),
            "processes_without_modules 가 기본 구현(processes)으로 떨어졌다"
        );
        assert_eq!(m.expand("x"), "<x>");
        assert_eq!(m.profile_of("u").as_deref(), Some("profile:u"));
        assert_eq!(m.own_sid().as_deref(), Some("S-1-5-18"));
        let r = m.expand_roots("%X%", false);
        assert_eq!(
            (r.roots, r.notes),
            (vec!["%X%!".to_string()], vec!["note".to_string()])
        );
        // 걷기 셋은 저마다 제 메서드로 간다 — walk_files · subdirs 가 기본 구현(walk 뒤 거르기)으로 떨어지지 않는다.
        m.walk_files("r", 9, &[], false).unwrap();
        m.subdirs("r", 9).unwrap();
        assert_eq!(
            (m.inner.walks.get(), m.inner.files.get(), m.inner.subs.get()),
            (0, 1, 1)
        );
    }
}
