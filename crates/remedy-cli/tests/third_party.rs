//! 메뉴의 키 입력 · 원시 모드에 쓰는 crossterm 은 저장소의 사본(`crates/third_party/crossterm`)이다 — 작업 공간
//! `Cargo.toml` 의 `[patch.crates-io]`. 사본은 상류 0.29.0 에서 유닉스의 `tput` 폴백 하나를 뺀 것이다(상류 #1136).
//!
//! 두 가지를 본다: 지은 실행 파일이 그 사본을 쓰는가(잠금 파일의 crossterm 에 출처가 없다), 사본이 외부 프로그램을
//! 띄우는 코드를 담지 않는가. 둘 다 두 OS 에서 돈다 — 유닉스 코드도 문자열로 본다.

use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).expect("사본 폴더를 읽지 못했다") {
        let p = e.expect("폴더 항목").path();
        if p.is_dir() {
            collect_rs(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn crossterm_is_the_vendored_copy() {
    let lock =
        std::fs::read_to_string(root().join("Cargo.lock")).expect("Cargo.lock 을 읽지 못했다");
    let blocks: Vec<&str> = lock
        .split("[[package]]")
        .filter(|b| b.lines().any(|l| l.trim() == "name = \"crossterm\""))
        .collect();
    assert_eq!(
        blocks.len(),
        1,
        "잠금 파일의 crossterm 은 하나여야 한다: {blocks:?}"
    );
    assert!(
        !blocks[0]
            .lines()
            .any(|l| l.trim_start().starts_with("source")),
        "crossterm 이 레지스트리에서 온다 — [patch.crates-io] 의 사본이 걸리지 않았다:{}",
        blocks[0]
    );
}

#[test]
fn vendored_crossterm_starts_no_programs() {
    let mut files = Vec::new();
    collect_rs(&root().join("crates/third_party/crossterm/src"), &mut files);
    assert!(
        files.len() > 40,
        "사본 src 의 .rs 가 {}개뿐이다",
        files.len()
    );
    // 앞 글자가 식별자 글자면 다른 이름이다(사본의 시험 코드에 `FakeCommand::new` 가 있다).
    const SPAWN: [&str; 5] = [
        "process::Command",
        "Command::new",
        "posix_spawn",
        "execv",
        "execl",
    ];
    let spawns = |line: &str| {
        SPAWN.iter().any(|s| {
            line.match_indices(s).any(|(at, _)| {
                !line[..at]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_')
            })
        })
    };
    let mut hits = Vec::new();
    for f in &files {
        let text = std::fs::read_to_string(f).expect("사본 파일을 읽지 못했다");
        for (i, line) in text.lines().enumerate() {
            if spawns(line) {
                hits.push(format!("{}:{}: {}", f.display(), i + 1, line.trim()));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "사본이 외부 프로그램을 띄운다:\n{}",
        hits.join("\n")
    );
}
