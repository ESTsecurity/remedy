//! `dir` — 룰이 선언한 자리의 **폴더 항목**을 담는가(이슈 #204 · 2026-12-02).
//!
//! 파일 수집은 폴더 항목을 건너뛴다. 그래서 내용 없이 폴더만 남은 자리를 어느 룰도 근거로 쓸 수 없었다. 폴더는
//! 파일 수집과 따로 걸어 담는다 — 여기서 잰다: 폴더만 담는가, 파일 수집의 결과가 그대로인가, 걷기가 잘리면 잘림으로
//! 남는가.

use remedy_artifacts::Scope;
use remedy_collect::Collector;
use remedy_platform::read::{FsEntry, FsRead, Seen, WalkResult};
use remedy_platform::PlatformError;
use remedy_sdk::catalog::{Platform, Subject};

/// 뿌리 하나 아래의 항목들 — `(경로, 폴더인가)`.
struct Fs {
    root: String,
    entries: Vec<(String, bool)>,
    truncated: bool,
}

impl FsRead for Fs {
    fn walk(&self, root: &str, _limit: usize) -> Result<WalkResult, PlatformError> {
        let entries = if root == self.root {
            self.entries
                .iter()
                .map(|(p, dir)| FsEntry {
                    path: p.clone(),
                    is_dir: *dir,
                    is_reparse: false,
                    size: if *dir { 0 } else { 4 },
                    mtime: "2026-12-02T00:00:00Z".into(),
                    ctime: None,
                    mode: None,
                })
                .collect()
        } else {
            Vec::new()
        };
        Ok(WalkResult {
            entries,
            truncated: self.truncated,
            denied: 0,
            denied_paths: Vec::new(),
        })
    }
    fn read_file(&self, _path: &str, _max: u64) -> Result<Option<Vec<u8>>, PlatformError> {
        Ok(Some(b"body".to_vec()))
    }
    fn read_range(
        &self,
        _path: &str,
        _offset: u64,
        _len: usize,
    ) -> Result<(u64, Vec<u8>), PlatformError> {
        Ok((0, Vec::new()))
    }
    fn look(&self, path: &str) -> Seen {
        if path == self.root {
            Seen::Present
        } else {
            Seen::Absent
        }
    }
}

fn fs(truncated: bool) -> Fs {
    Fs {
        root: "/opt".into(),
        entries: vec![
            ("/opt/app".into(), true),
            ("/opt/app/run.bin".into(), false),
            // 치운 뒤 내용 없이 남은 설치 폴더 — 이 이슈가 짚으려는 꼴.
            ("/opt/leftover".into(), true),
        ],
        truncated,
    }
}

fn scope(subjects: Vec<Subject>) -> Scope {
    let mut s = Scope::diagnostic(vec!["/opt".into()], Platform::Linux);
    s.subjects = subjects;
    s
}

#[test]
fn only_folders_are_recorded_as_dir() {
    let c = Collector::new(fs(false));
    let h = c.dirs(&scope(vec![Subject::Dir])).unwrap();
    let paths: Vec<&str> = h.records.iter().map(|r| r.path.as_str()).collect();
    assert_eq!(paths, vec!["/opt/app", "/opt/leftover"]);
    assert!(!h.truncated);
}

/// `dir` 을 함께 선언해도 `file` 의 레코드는 같다 — 폴더는 따로 걷는다.
#[test]
fn file_records_do_not_change_when_dir_is_declared() {
    let c = Collector::new(fs(false));
    let only_file = c.files(&scope(vec![Subject::File]), None).unwrap();
    let with_dir = c
        .files(&scope(vec![Subject::File, Subject::Dir]), None)
        .unwrap();
    let paths = |h: &remedy_artifacts::Harvest<remedy_artifacts::FileRecord>| {
        h.records.iter().map(|r| r.path.clone()).collect::<Vec<_>>()
    };
    assert_eq!(paths(&only_file), vec!["/opt/app/run.bin".to_string()]);
    assert_eq!(paths(&only_file), paths(&with_dir));
}

/// 걷기가 잘리면 폴더 수확도 잘림이다 — *"폴더가 없다"* 로 읽히지 않게.
#[test]
fn a_truncated_walk_leaves_the_dir_harvest_truncated() {
    let c = Collector::new(fs(true));
    let h = c.dirs(&scope(vec![Subject::Dir])).unwrap();
    assert!(h.truncated);
}
