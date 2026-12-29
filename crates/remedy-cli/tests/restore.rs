//! `restore` 의 **종료 코드와 부작용**을 실제 바이너리로 확인한다.
//!
//! 무인 배포는 종료 코드만 본다. "가드가 막았다"(5)와 "하지 않았다"(2)와
//! "복원했다"(0)가 뒤섞이면 후속 조치가 어긋난다.
//!
//! 그리고 여기서 재는 것의 절반은 **하지 않은 일**이다 — 계획만 보였을 때
//! 파일이 생기지 않았는가, 가드가 막았을 때 보호 경로에 쓰지 않았는가.

use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_remedy")
}

struct Lab {
    dir: PathBuf,
}

impl Lab {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("remedy-restore-it-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }
    fn path(&self, rel: &str) -> PathBuf {
        self.dir.join(rel)
    }
    fn s(&self, rel: &str) -> String {
        self.path(rel).to_string_lossy().to_string()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// 컨테이너를 만든다. 격리물을 **만드는** 것은 P6 의 몫이라 제품 CLI 에 없다.
fn make_container(out: &Path, entries: Vec<(&str, &[u8], serde_json::Value)>, passphrase: &str) {
    use remedy_core::quarantine::{ContentKey, Header};
    let ck = ContentKey::generate().unwrap();
    let header = Header {
        run_id: "01JTEST0000000000000000A".into(),
        created: "2026-08-21T00:00:00Z".into(),
        core_version: "0".into(),
        cipher: "xchacha20poly1305".into(),
        wraps: vec![remedy_quarantine::wrap_with_passphrase(passphrase, &ck).unwrap()],
    };
    let mut b = remedy_quarantine::Builder::new(header, "it-fixture");
    for (origin, content, meta) in entries {
        b.add(remedy_quarantine::Entry {
            kind: remedy_sdk::EntryKind::File,
            origin: origin.to_string(),
            meta,
            content: content.to_vec(),
        });
    }
    std::fs::write(out, b.seal(&ck).unwrap()).unwrap();
}

/// [`make_container`] 의 회차.
const RUN: &str = "01JTEST0000000000000000A";

/// 이 기계에서 끝난 회차 `run` 의 저널을 `state` 에 둔다 — 항목 `e0` · `e1` … 을 `dests` 에서 담았다. 제자리 복원은 이
/// 기록이 있어야 한다.
fn finished_journal(state: &Path, run: &str, dests: &[&str]) -> PathBuf {
    let p = state.join("journal").join(format!("{run}.jsonl"));
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    let mut lines = vec![
        serde_json::json!({"rec": "start", "run_id": run, "plugin_id": "p",
        "plan_sha256": "a".repeat(64), "created": "2026-08-21T00:00:00Z"}),
    ];
    for (i, dest) in dests.iter().enumerate() {
        let seq = i + 1;
        lines.push(serde_json::json!({"rec": "intent", "seq": seq, "op": "file.quarantine_only", "target": dest}));
        lines.push(serde_json::json!({"rec": "backup", "seq": seq, "entry_id": format!("e{i}")}));
    }
    lines.push(serde_json::json!({"rec": "end", "run_id": run, "at": "2026-08-21T00:00:01Z"}));
    let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    std::fs::write(&p, text).unwrap();
    p
}

/// [`make_container`] 의 격리물을 이 기계(`state`)에서 담은 것으로 둔다.
fn ours(lab: &Lab, dests: &[&str]) -> PathBuf {
    finished_journal(&lab.path("state"), RUN, dests)
}

fn run(args: &[&str]) -> (i32, String) {
    // 시험은 한국어 문구를 단정한다. 기본 언어는 영어다 (2026-09-06).
    run_in("ko", args)
}

/// [`run`] 을 그 화면 언어로.
fn run_in(lang: &str, args: &[&str]) -> (i32, String) {
    let o = Command::new(bin())
        .args(args)
        .env("REMEDY_ELEVATION", "yes")
        .env("REMEDY_LANG", lang)
        .output()
        .expect("실행");
    let text = String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr);
    (o.status.code().unwrap_or(-1), text)
}

/// 영어 화면에 한글이 없다 — 화면이 되풀이한 이 시험의 임시 폴더는 빼고 잰다(목표 remedy_언어통일_콘솔안내 L4 ·
/// 2026-12-09).
fn assert_english(out: &str, lab: &Lab) {
    let dir = lab.dir.to_string_lossy();
    for l in out.lines() {
        let l = l.replace(dir.as_ref(), "");
        let hangul = l.chars().any(|c| {
            matches!(c,
                '\u{1100}'..='\u{11FF}' | '\u{3130}'..='\u{318F}' | '\u{A960}'..='\u{A97F}'
                | '\u{AC00}'..='\u{D7A3}' | '\u{D7B0}'..='\u{D7FF}')
        });
        assert!(!hangul, "영어 화면에 한글이 있다: {l}\n{out}");
    }
}

#[test]
fn plan_only_writes_nothing_and_exits_two() {
    let lab = Lab::new("planonly");
    let dest = lab.s("복원될 파일.bin");
    std::fs::write(lab.path("pass.txt"), "열쇠말").unwrap();
    make_container(
        &lab.path("c.rq"),
        vec![(dest.as_str(), b"original", serde_json::json!({}))],
        "열쇠말",
    );
    ours(&lab, &[&dest]);

    let (code, out) = run(&[
        "restore",
        "--container",
        &lab.s("c.rq"),
        "--passphrase-file",
        &lab.s("pass.txt"),
        "--state-dir",
        &lab.s("state"),
    ]);
    assert_eq!(code, 2, "계획만 보였으면 2 여야 한다\n{out}");
    assert!(out.contains("아무것도 하지 않았습니다"), "{out}");
    assert!(!Path::new(&dest).exists(), "계획만 보이는데 파일이 생겼다");
}

/// 격리물에 실린 룰 id 줄은 받는 사람의 말로 *검사 항목* · *Check item* 이다('플러그인' 이 아니다) — 머리의 다른
/// 줄과 같은 칸 너비(10)에 맞춘다. 치료가 계획의 룰 신원을 실으면서 새 격리물마다 이 줄이 선다.
#[test]
fn the_rule_line_of_a_container_says_check_item() {
    let lab = Lab::new("rule-line");
    let dest = lab.s("payload.bin");
    std::fs::write(lab.path("pass.txt"), "열쇠말").unwrap();
    make_container(
        &lab.path("c.rq"),
        vec![(dest.as_str(), b"original", serde_json::json!({}))],
        "열쇠말",
    );
    ours(&lab, &[&dest]);
    for (lang, line, head) in [
        ("ko", "검사 항목  : it-fixture", "실행 번호  : "),
        ("en", "Check item : it-fixture", "Run id     : "),
    ] {
        let (code, out) = run_in(
            lang,
            &[
                "restore",
                "--container",
                &lab.s("c.rq"),
                "--passphrase-file",
                &lab.s("pass.txt"),
                "--state-dir",
                &lab.s("state"),
            ],
        );
        assert_eq!(code, 2, "{lang}\n{out}");
        assert!(
            out.lines().any(|l| l.starts_with(head)),
            "{lang}: 칸 너비를 견줄 머리 줄이 없다\n{out}"
        );
        assert!(
            out.lines().any(|l| l == line),
            "{lang}: 룰 id 줄이 '{line}' 이 아니다\n{out}"
        );
    }
}

#[test]
fn yes_restores_the_exact_bytes_and_exits_zero() {
    let lab = Lab::new("yes");
    let dest = lab.s("payload.bin");
    let body: Vec<u8> = (0u8..=255).cycle().take(3000).collect();
    std::fs::write(lab.path("pass.txt"), "열쇠말").unwrap();
    make_container(
        &lab.path("c.rq"),
        vec![(dest.as_str(), &body, serde_json::json!({}))],
        "열쇠말",
    );
    let journal = ours(&lab, &[&dest]);
    let before = std::fs::read(&journal).unwrap();

    let (code, out) = run(&[
        "restore",
        "--container",
        &lab.s("c.rq"),
        "--passphrase-file",
        &lab.s("pass.txt"),
        "--state-dir",
        &lab.s("state"),
        "--yes",
    ]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(std::fs::read(&dest).unwrap(), body, "바이트가 달라졌다");
    // 이미 끝난 회차다 — 닫을 것이 없으니 저널에 덧붙이지도 잠금 파일을 만들지도 않는다.
    assert_eq!(
        std::fs::read(&journal).unwrap(),
        before,
        "끝난 저널에 덧붙였다"
    );
    assert!(
        !lab.path("state").join("remedy.lock").exists(),
        "닫을 것이 없는데 상태 폴더를 잠갔다"
    );
}

/// 파괴를 적기 전에 멈춘 저널(Start · Intent · Backup)을 상태 폴더에 둔다.
fn stopped_journal(lab: &Lab, dest: &str) -> PathBuf {
    stopped_journal_in(&lab.path("state"), dest)
}

/// [`stopped_journal`] 을 상태 폴더 `state` 에 둔다.
fn stopped_journal_in(state: &Path, dest: &str) -> PathBuf {
    let p = state.join("journal").join(format!("{RUN}.jsonl"));
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    let lines = [
        serde_json::json!({"rec": "start", "run_id": RUN, "plugin_id": "p",
            "plan_sha256": "a".repeat(64), "created": "2026-08-21T00:00:00Z"}),
        serde_json::json!({"rec": "intent", "seq": 1, "op": "file.quarantine_only", "target": dest}),
        serde_json::json!({"rec": "backup", "seq": 1, "entry_id": "e0"}),
    ];
    let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    std::fs::write(&p, text).unwrap();
    p
}

/// 끝나지 않은 회차의 격리물 하나와 그 저널 — 되돌릴 자리 · 저널 경로를 돌려준다.
fn stopped_run(lab: &Lab) -> (String, PathBuf) {
    let dest = lab.s("payload.bin");
    std::fs::write(lab.path("pass.txt"), "열쇠말").unwrap();
    make_container(
        &lab.path("c.rq"),
        vec![(dest.as_str(), b"original", serde_json::json!({}))],
        "열쇠말",
    );
    let journal = stopped_journal(lab, &dest);
    (dest, journal)
}

/// 원래 자리에 쓰지 않고 `out` 폴더로 꺼낸다.
fn extract(lab: &Lab) -> (i32, String) {
    run(&[
        "restore",
        "--container",
        &lab.s("c.rq"),
        "--passphrase-file",
        &lab.s("pass.txt"),
        "--state-dir",
        &lab.s("state"),
        "--extract-to",
        &lab.s("out"),
        "--yes",
    ])
}

fn restore_yes(lab: &Lab, lang: &str) -> (i32, String) {
    run_in(
        lang,
        &[
            "restore",
            "--container",
            &lab.s("c.rq"),
            "--passphrase-file",
            &lab.s("pass.txt"),
            "--state-dir",
            &lab.s("state"),
            "--yes",
        ],
    )
}

#[test]
fn restore_takes_the_unfinished_run_it_puts_back_out_of_resume() {
    // 파괴 도중에 멈춘 회차를 되돌린 뒤 이어받으면 되돌린 대상을 다시 지운다 — 되돌리기 전에 그 저널을 닫는다.
    let lab = Lab::new("closes");
    let (dest, journal) = stopped_run(&lab);
    let (code, out) = restore_yes(&lab, "ko");
    assert_eq!(code, 0, "{out}");
    assert_eq!(std::fs::read(&dest).unwrap(), b"original");
    assert!(
        out.contains("이 작업은 이어서 하기 대상에서 뺐습니다."),
        "{out}"
    );
    let text = std::fs::read_to_string(&journal).unwrap();
    let last = text.lines().last().unwrap_or_default();
    assert!(
        last.contains(r#""rec":"end""#) && last.contains(r#""by":"restore""#),
        "{text}"
    );

    // 다시 되돌려도 다시 닫지 않는다 — 이미 끝난 회차다.
    let (code, out) = restore_yes(&lab, "ko");
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains("이어서 하기 대상에서"), "{out}");
    assert_eq!(std::fs::read_to_string(&journal).unwrap(), text);

    // 그 줄도 화면 언어다.
    let lab = Lab::new("closes-en");
    stopped_run(&lab);
    let (code, en) = restore_yes(&lab, "en");
    assert_eq!(code, 0, "{en}");
    assert!(
        en.contains("This run was removed from the runs that can be resumed."),
        "{en}"
    );
    assert_english(&en, &lab);
}

#[test]
fn restore_closes_the_run_in_the_state_folder_the_container_sits_in() {
    // 같은 회차의 기록이 두 상태 폴더에 있을 때(폴더를 옮겨 둔 PC) `--container <S>/quarantine/<회차>.rq` 를 다른
    // `--state-dir` 로 되돌려도 S 의 회차를 닫는다 — 닫지 않으면 S 의 메뉴 · `resume --state-dir <S>` 가 되돌린 대상을 다시
    // 지운다. 적힌 꼴은 셋이다 — 그 폴더의 경로 · 맨 파일 이름(그 폴더 안에서 부름) · Windows 의 다른 대소문자.
    let mut ways = vec!["path", "bare"];
    if cfg!(windows) {
        ways.push("upper");
    }
    for way in ways {
        let lab = Lab::new(&format!("closes-home-{way}"));
        let dest = lab.s("payload.bin");
        std::fs::write(lab.path("pass.txt"), "열쇠말").unwrap();
        let home = lab.path("home");
        let file = format!("{RUN}.rq");
        let container = home.join("quarantine").join(&file);
        std::fs::create_dir_all(container.parent().unwrap()).unwrap();
        make_container(
            &container,
            vec![(dest.as_str(), b"original", serde_json::json!({}))],
            "열쇠말",
        );
        let journal = stopped_journal_in(&home, &dest);
        let given_journal = ours(&lab, &[&dest]);
        let given_before = std::fs::read(&given_journal).unwrap();
        let given = match way {
            "path" => container.to_string_lossy().to_string(),
            "bare" => file.clone(),
            _ => home
                .join("QUARANTINE")
                .join(&file)
                .to_string_lossy()
                .to_string(),
        };
        let mut cmd = Command::new(bin());
        cmd.args([
            "restore",
            "--container",
            &given,
            "--passphrase-file",
            &lab.s("pass.txt"),
            "--state-dir",
            &lab.s("state"),
            "--yes",
        ])
        .env("REMEDY_ELEVATION", "yes")
        .env("REMEDY_LANG", "ko");
        if way == "bare" {
            cmd.current_dir(container.parent().unwrap());
        }
        let o = cmd.output().expect("실행");
        let out =
            String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(0), "{way}: {out}");
        assert_eq!(std::fs::read(&dest).unwrap(), b"original", "{way}");
        let text = std::fs::read_to_string(&journal).unwrap();
        let last = text.lines().last().unwrap_or_default();
        assert!(
            last.contains(r#""rec":"end""#) && last.contains(r#""by":"restore""#),
            "{way}: 격리물이 놓인 상태 폴더의 회차를 닫지 않았다\n{text}\n{out}"
        );
        // 준 상태 폴더의 회차는 이미 끝났다 — 덧붙이지 않는다.
        assert_eq!(
            std::fs::read(&given_journal).unwrap(),
            given_before,
            "{way}: {out}"
        );
    }
}

/// 제자리 복원은 **준 상태 폴더의 기록**으로만 한다 — 격리물 옆에 놓인 기록은 격리물과 함께 넘어올 수 있어 읽지 않는다.
/// 막은 까닭은 두 길(치료할 때의 `--state-dir` · `--extract-to`)을 함께 말한다.
#[test]
fn a_container_without_a_record_in_the_given_state_folder_is_held_back() {
    let lab = Lab::new("other-state");
    let dest = lab.s("payload.bin");
    std::fs::write(lab.path("pass.txt"), "열쇠말").unwrap();
    let home = lab.path("home");
    let container = home.join("quarantine").join(format!("{RUN}.rq"));
    std::fs::create_dir_all(container.parent().unwrap()).unwrap();
    make_container(
        &container,
        vec![(dest.as_str(), b"original", serde_json::json!({}))],
        "열쇠말",
    );
    finished_journal(&home, RUN, &[&dest]);
    let with = |lang: &str, state: &Path| {
        run_in(
            lang,
            &[
                "restore",
                "--container",
                &container.to_string_lossy(),
                "--passphrase-file",
                &lab.s("pass.txt"),
                "--state-dir",
                &state.to_string_lossy(),
                "--yes",
            ],
        )
    };

    let (code, out) = with("ko", &lab.path("state"));
    assert_eq!(code, 5, "{out}");
    assert!(!Path::new(&dest).exists(), "기록 없이 썼다\n{out}");
    for want in [
        "치료 기록(저널)",
        "--state-dir",
        "--extract-to",
        HELD_END_LINE,
    ] {
        assert!(out.contains(want), "'{want}' 가 없다\n{out}");
    }
    let (code, en) = with("en", &lab.path("state"));
    assert_eq!(code, 5, "{en}");
    assert!(en.contains("does not list this item"), "{en}");
    assert_english(&en, &lab);

    let (code, out) = with("ko", &home);
    assert_eq!(code, 0, "{out}");
    assert_eq!(std::fs::read(&dest).unwrap(), b"original");
}

#[test]
fn restore_stops_with_five_and_restores_nothing_while_the_state_folder_is_locked() {
    // 같은 상태 폴더에서 다른 remedy 가 돈다 — 닫는 줄이 그 실행의 줄과 섞이지 않게 기다리지 않고 멈춘다.
    let lab = Lab::new("locked");
    let (dest, journal) = stopped_run(&lab);
    let before = std::fs::read(&journal).unwrap();
    let held = remedy_core::RunLock::acquire(&lab.path("state")).unwrap();
    for lang in ["ko", "en"] {
        let (code, out) = restore_yes(&lab, lang);
        assert_eq!(code, 5, "{lang}: {out}");
        assert!(
            !Path::new(&dest).exists(),
            "{lang}: 잠긴 채 되돌렸다\n{out}"
        );
        assert_eq!(
            std::fs::read(&journal).unwrap(),
            before,
            "{lang}: 저널에 썼다"
        );
        if lang == "en" {
            assert_english(&out, &lab);
        }
    }
    drop(held);
}

#[test]
fn restore_stops_with_four_and_restores_nothing_on_a_journal_line_it_cannot_read() {
    // 개행으로 끝난 온전한 줄이 읽히지 않는다(더 새 엔진의 기록일 수 있다) — 자르지 않고, 닫지 못하니 되돌리지도 않는다.
    let lab = Lab::new("unreadable");
    let (dest, journal) = stopped_run(&lab);
    {
        use std::io::Write;
        std::fs::OpenOptions::new()
            .append(true)
            .open(&journal)
            .unwrap()
            .write_all(b"{\"rec\":\"from_a_newer_engine\",\"seq\":1}\n")
            .unwrap();
    }
    let before = std::fs::read(&journal).unwrap();
    for lang in ["ko", "en"] {
        let (code, out) = restore_yes(&lab, lang);
        assert_eq!(code, 4, "{lang}: {out}");
        assert!(
            !Path::new(&dest).exists(),
            "{lang}: 닫지 못한 채 되돌렸다\n{out}"
        );
        assert_eq!(
            std::fs::read(&journal).unwrap(),
            before,
            "{lang}: 저널을 바꿨다"
        );
        if lang == "en" {
            assert_english(&out, &lab);
        }
    }
}

/// 기록을 **읽지 못한 것**은 기록이 없는 것이 아니다 — 가드 차단(5)이 아니라 입출력 · 입력 오류(4)로 멈추고 원인 줄이
/// 그 파일을 가리킨다. 원래 자리에 쓰지 않는 `--extract-to` 는 기록을 보지 않으므로 그때도 꺼낸다.
#[test]
fn a_journal_that_cannot_be_read_is_four_and_does_not_stop_extracting() {
    let lab = Lab::new("journal-io");
    let (dest, journal) = stopped_run(&lab);

    // (1) 그 자리에 파일이 아닌 것이 있다.
    std::fs::remove_file(&journal).unwrap();
    std::fs::create_dir(&journal).unwrap();
    for lang in ["ko", "en"] {
        let (code, out) = restore_yes(&lab, lang);
        assert_eq!(code, 4, "{lang}: {out}");
        assert!(
            out.contains(&*journal.to_string_lossy()),
            "{lang}: 어느 파일인지 말하지 않는다\n{out}"
        );
        assert!(!Path::new(&dest).exists(), "{lang}: {out}");
    }
    let (code, out) = extract(&lab);
    assert_eq!(code, 0, "{out}");
    std::fs::remove_dir_all(lab.path("out")).unwrap();

    // (2) 담은 기록 앞에 읽히지 않는 줄이 있다 — 그 항목이 기록에 있는지 모른다. `--yes` 없는 미리 보기도 같다.
    std::fs::remove_dir(&journal).unwrap();
    stopped_journal(&lab, &dest);
    let text = std::fs::read_to_string(&journal).unwrap();
    let mut lines: Vec<&str> = text.lines().collect();
    lines.insert(2, r#"{"rec":"from_a_newer_engine","seq":1}"#);
    std::fs::write(&journal, format!("{}\n", lines.join("\n"))).unwrap();
    let (code, out) = restore_yes(&lab, "ko");
    assert_eq!(code, 4, "{out}");
    let (code, out) = run(&[
        "restore",
        "--container",
        &lab.s("c.rq"),
        "--passphrase-file",
        &lab.s("pass.txt"),
        "--state-dir",
        &lab.s("state"),
    ]);
    assert_eq!(code, 4, "{out}");
    assert!(!Path::new(&dest).exists(), "{out}");
    let (code, out) = extract(&lab);
    assert_eq!(code, 0, "{out}");
}

/// 담는 도중에 멈춘 회차는 바뀐 것이 없다 — 막은 까닭(기록에 없는 항목)만 말하면 남의 격리물로 읽히므로 그 사실을 함께
/// 말한다. 담기를 마친 회차에는 이 줄이 없다.
#[test]
fn a_run_that_stopped_while_taking_copies_says_nothing_was_changed() {
    let lab = Lab::new("stopped-taking");
    let (dest, journal) = stopped_run(&lab);
    let text = std::fs::read_to_string(&journal).unwrap();
    let kept: Vec<&str> = text.lines().filter(|l| !l.contains("entry_id")).collect();
    assert_eq!(kept.len(), 2, "{text}");
    std::fs::write(&journal, format!("{}\n", kept.join("\n"))).unwrap();
    for (lang, want) in [
        ("ko", "그때까지 이 컴퓨터에서 바뀐 것은 없습니다"),
        ("en", "up to then nothing had been changed on this computer"),
    ] {
        let (code, out) = restore_yes(&lab, lang);
        assert_eq!(code, 5, "{lang}: {out}");
        assert!(out.contains(want), "{lang}: {out}");
        assert!(!Path::new(&dest).exists(), "{lang}: {out}");
        if lang == "en" {
            assert_english(&out, &lab);
        }
    }

    // 남의 격리물(기록이 없다)에는 그렇게 말하지 않는다 — 이 컴퓨터에서 무슨 일이 있었는지 모른다.
    std::fs::remove_file(&journal).unwrap();
    let (code, out) = restore_yes(&lab, "ko");
    assert_eq!(code, 5, "{out}");
    assert!(!out.contains("바뀐 것은 없습니다"), "{out}");
}

#[test]
fn a_protected_destination_stops_the_whole_restore_with_five() {
    // **복원도 쓰기다.** 하나라도 보호 대상을 가리키면 전부 멈춘다 — 남은 것만
    // 골라 복원하려면 `--entry` 로 명시해야 한다. 조용히 일부만 하면 사용자는
    // 무엇이 빠졌는지 모른다.
    let lab = Lab::new("guard");
    // 컨테이너는 **호스트가 만든 것**이라 이 기계의 저널에 대응하는 기록이
    // 없다. 그것이 이 시험의 핵심이다 — 넘겨받은 격리물은 보호 경로에 쓸 수
    // 없어야 하고, 판별자는 컨테이너가 아니라 **우리 저널**이다
    // (`restore.rs` 의 `vouched`).
    let bait = if cfg!(windows) {
        "C:\\Windows\\System32\\remedy-it-must-not-write.dll"
    } else {
        "/etc/remedy-it-must-not-write"
    };
    let safe = lab.s("safe.bin");
    std::fs::write(lab.path("pass.txt"), "열쇠말").unwrap();
    make_container(
        &lab.path("c.rq"),
        vec![
            (safe.as_str(), b"safe", serde_json::json!({})),
            (bait, b"bait", serde_json::json!({})),
        ],
        "열쇠말",
    );
    ours(&lab, &[&safe]);

    let (code, out) = run(&[
        "restore",
        "--container",
        &lab.s("c.rq"),
        "--passphrase-file",
        &lab.s("pass.txt"),
        "--state-dir",
        &lab.s("state"),
        "--yes",
    ]);
    assert_eq!(code, 5, "가드 중단은 5 여야 한다\n{out}");
    assert!(!Path::new(bait).exists(), "보호 경로에 썼다");
    assert!(
        !Path::new(&safe).exists(),
        "가드가 막았는데 나머지를 복원했다"
    );
}

#[test]
fn an_unexpanded_token_is_refused() {
    // 불변식 R. 토큰이 남아 있으면 다른 머신에서 다른 곳으로 복원된다.
    let lab = Lab::new("token");
    std::fs::write(lab.path("pass.txt"), "열쇠말").unwrap();
    make_container(
        &lab.path("c.rq"),
        vec![(
            "%LOCALAPPDATA%\\Programs\\evil\\x.exe",
            b"x",
            serde_json::json!({}),
        )],
        "열쇠말",
    );

    let (code, out) = run(&[
        "restore",
        "--container",
        &lab.s("c.rq"),
        "--passphrase-file",
        &lab.s("pass.txt"),
        "--state-dir",
        &lab.s("state"),
        "--yes",
    ]);
    assert_eq!(code, 5, "{out}");
    assert!(out.contains("불변식 R"), "{out}");
}

#[test]
fn extract_mode_never_touches_the_original_path() {
    // 꺼내기는 원본 자리에 쓰지 않는다. 보호 경로 항목도 꺼낼 수는 있어야 한다 —
    // 그것이 오탐 복구의 마지막 수단이다 (설계-02 §9).
    let lab = Lab::new("extract");
    let bait = if cfg!(windows) {
        "C:\\Windows\\System32\\remedy-it-extract-only.dll"
    } else {
        "/etc/remedy-it-extract-only"
    };
    std::fs::write(lab.path("pass.txt"), "열쇠말").unwrap();
    make_container(
        &lab.path("c.rq"),
        vec![(bait, b"payload", serde_json::json!({}))],
        "열쇠말",
    );

    let (code, out) = run(&[
        "restore",
        "--container",
        &lab.s("c.rq"),
        "--passphrase-file",
        &lab.s("pass.txt"),
        "--state-dir",
        &lab.s("state"),
        "--extract-to",
        &lab.s("out"),
        "--yes",
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(!Path::new(bait).exists(), "원본 자리에 썼다");
    let got: Vec<_> = std::fs::read_dir(lab.path("out")).unwrap().collect();
    assert_eq!(got.len(), 1, "꺼낸 파일이 없다");
}

/// `--yes` 로 되돌리고 그 화면에서 '복원 [e0]' 줄 뒤만 돌려준다 — 계획 쪽의 '복원 불가' 줄과 가르기 위해서다.
fn restore_and_take_the_after_part(
    lab: &Lab,
    dest: &str,
    meta: serde_json::Value,
) -> (i32, String) {
    std::fs::write(lab.path("pass.txt"), "열쇠말").unwrap();
    make_container(&lab.path("c.rq"), vec![(dest, b"x", meta)], "열쇠말");
    ours(lab, &[dest]);
    let (code, out) = run(&[
        "restore",
        "--container",
        &lab.s("c.rq"),
        "--passphrase-file",
        &lab.s("pass.txt"),
        "--state-dir",
        &lab.s("state"),
        "--yes",
    ]);
    let after = out
        .split_once("  복원 [e0]")
        .map(|(_, a)| a.to_string())
        .unwrap_or_else(|| panic!("복원 줄이 없다\n{out}"));
    (code, after)
}

#[cfg(windows)]
#[test]
fn what_the_plan_promised_but_the_restore_missed_is_said_after_restoring() {
    // 계획은 담아 둔 SDDL 을 되돌린다고 하지만 그 문자열이 SDDL 이 아니라는 것은 쓸 때에야 안다. 1.26.0 은 복원
    // 뒤의 보고서를 찍지 않아 '복원 [e0] … (content · …)' 줄만 남고 못 된 것이 화면에서 사라졌다(이슈 #172 ①).
    // 종료 코드는 그대로 0 이다 — 본문은 돌아왔다.
    let lab = Lab::new("missed");
    let dest = lab.s("payload.bin");
    let meta = serde_json::json!({ "sddl": "이건 SDDL 이 아니다" });
    let (code, after) = restore_and_take_the_after_part(&lab, &dest, meta);
    assert_eq!(code, 0, "{after}");
    assert!(
        after.contains("복원 불가  sddl: SDDL 을 해석하지 못했습니다"),
        "되돌린 뒤 못 된 것을 말하지 않는다\n{after}"
    );
}

#[cfg(unix)]
#[test]
fn what_the_plan_promised_but_the_restore_missed_is_said_after_restoring() {
    // 계획은 담아 둔 소유자를 되돌린다고 하지만 남의 uid 로 chown 하는 길은 root 에서만 열린다 — root 가 아닌
    // 회차는 쓸 때에야 막힌다. 1.26.0 은 소유자를 되돌리지 않고 복원 뒤의 보고서도 찍지 않았다(이슈 #172 ①).
    // 소유자를 되돌리지 못하면 setuid · setgid 를 뺀다 — 남의 것이던 4755 가 되돌린 사람의 4755 가 되지 않는다.
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let lab = Lab::new("missed");
    let dest = lab.s("tool");
    let root = std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0);
    let meta = serde_json::json!({ "uid": 65534, "gid": 65534, "mode": 0o104755 });
    let (code, after) = restore_and_take_the_after_part(&lab, &dest, meta);
    assert_eq!(code, 0, "{after}");
    let md = std::fs::metadata(&dest).unwrap();
    // 가운뎃점은 터미널이 UTF-8 이 아니면 `|` 로 찍힌다 — 칸 이름의 차례만 본다.
    let first = after.lines().next().unwrap_or("");
    if root {
        let (o, m) = (first.find("owner"), first.find("mode"));
        assert!(
            o.is_some() && o < m,
            "소유자를 mode 보다 먼저 되돌린다\n{after}"
        );
        assert_eq!(md.uid(), 65534, "{after}");
        assert_eq!(md.permissions().mode() & 0o7777, 0o4755, "{after}");
        assert!(!after.contains("복원 불가"), "{after}");
    } else {
        assert!(after.contains("복원 불가  owner: "), "{after}");
        assert!(
            after.contains("복원 불가  mode: 소유자를 되돌리지 못해"),
            "{after}"
        );
        assert_eq!(md.permissions().mode() & 0o7777, 0o755, "{after}");
    }
}

#[cfg(unix)]
#[test]
fn a_user_link_on_the_way_stops_the_restore_with_five_and_writes_nothing() {
    // 1.26.0 에서 잰 꼴(이슈 #172 ①) — 격리된 파일의 부모를 사용자가 root 의 자리를 가리키는 링크로 바꿔 두자
    // 제자리 복원이 그 링크를 따라 root 의 자리에 담아 둔 이름 · 바이트 · 소유자 · 4755 를 썼다. 가드가 막고(5)
    // 아무것도 쓰지 않는다. root 로 돌면 링크를 남의 uid(4242)로 바꾸고, 아니면 링크가 이미 이 시험의 것이다.
    use std::os::unix::fs::{lchown, symlink, MetadataExt};
    let lab = Lab::new("linkguard");
    let place = lab.path("root-place");
    std::fs::create_dir_all(&place).unwrap();
    let bin = lab.path("bin");
    symlink(&place, &bin).unwrap();
    if std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0) {
        lchown(&bin, Some(4242), Some(4242)).unwrap();
    }
    let tool = lab.s("bin/tool");
    std::fs::write(lab.path("pass.txt"), "열쇠말").unwrap();
    make_container(
        &lab.path("c.rq"),
        vec![(
            tool.as_str(),
            b"x",
            serde_json::json!({ "mode": 0o104755, "uid": 4242, "gid": 4242 }),
        )],
        "열쇠말",
    );
    ours(&lab, &[&tool]);
    let (code, out) = run(&[
        "restore",
        "--container",
        &lab.s("c.rq"),
        "--passphrase-file",
        &lab.s("pass.txt"),
        "--state-dir",
        &lab.s("state"),
        "--yes",
    ]);
    assert_eq!(code, 5, "가드 중단은 5 여야 한다\n{out}");
    assert!(out.contains("링크를 따라 쓰지 않습니다"), "{out}");
    // 끝 줄은 막은 까닭을 따른다 — 링크 가드만 막았으면 보호 대상의 줄이 아니다.
    assert!(!out.contains(HELD_END_LINE), "{out}");
    assert!(out.contains(LINK_END_LINE), "{out}");
    assert!(
        std::fs::read_dir(&place).unwrap().next().is_none(),
        "링크가 가리킨 자리에 썼다\n{out}"
    );
    assert!(std::fs::symlink_metadata(&bin)
        .unwrap()
        .file_type()
        .is_symlink());
}

/// 보호 대상이거나 이 기계의 기록이 없어 막은 항목의 끝 줄.
const HELD_END_LINE: &str =
    "주의: 복원도 쓰기입니다. 보호 대상이나 이 컴퓨터에 치료 기록이 없는 자리에는 쓰지 않습니다.";

/// 링크 가드가 막은 항목의 끝 줄.
#[cfg(unix)]
const LINK_END_LINE: &str = "주의: 복원도 쓰기입니다. 링크를 따라 다른 자리에 쓰지 않습니다.";

#[cfg(unix)]
#[test]
fn a_link_hold_and_a_protected_hold_each_get_their_end_line() {
    // 보호 대상과 링크 가드가 함께 막으면 끝 줄이 둘이다 — 지우는 중인 서비스의 줄과 같은 꼴이다.
    use std::os::unix::fs::{lchown, symlink, MetadataExt};
    let lab = Lab::new("linkguard-mixed");
    let place = lab.path("root-place");
    std::fs::create_dir_all(&place).unwrap();
    let bin = lab.path("bin");
    symlink(&place, &bin).unwrap();
    if std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0) {
        lchown(&bin, Some(4242), Some(4242)).unwrap();
    }
    let tool = lab.s("bin/tool");
    let bait = "/etc/remedy-it-must-not-write-mixed";
    std::fs::write(lab.path("pass.txt"), "열쇠말").unwrap();
    make_container(
        &lab.path("c.rq"),
        vec![
            (tool.as_str(), b"x", serde_json::json!({})),
            (bait, b"bait", serde_json::json!({})),
        ],
        "열쇠말",
    );
    ours(&lab, &[&tool]);
    let (code, out) = run(&[
        "restore",
        "--container",
        &lab.s("c.rq"),
        "--passphrase-file",
        &lab.s("pass.txt"),
        "--state-dir",
        &lab.s("state"),
        "--yes",
    ]);
    assert_eq!(code, 5, "{out}");
    assert!(out.contains(HELD_END_LINE), "{out}");
    assert!(out.contains(LINK_END_LINE), "{out}");
    assert!(!Path::new(bait).exists(), "보호 경로에 썼다");
    assert!(std::fs::read_dir(&place).unwrap().next().is_none());
}

#[test]
fn a_wrong_passphrase_does_not_open_it() {
    let lab = Lab::new("wrongpass");
    std::fs::write(lab.path("pass.txt"), "틀린 말").unwrap();
    make_container(
        &lab.path("c.rq"),
        vec![(lab.s("x").as_str(), b"x", serde_json::json!({}))],
        "맞는 말",
    );
    let (code, out) = run(&[
        "restore",
        "--container",
        &lab.s("c.rq"),
        "--passphrase-file",
        &lab.s("pass.txt"),
        "--state-dir",
        &lab.s("state"),
        "--yes",
    ]);
    assert_eq!(code, 4, "{out}");
    assert!(out.contains("개봉 실패"), "{out}");

    // 열쇠 안내도 화면 언어다 — 한국어는 바뀌기 전 글 그대로다(목표 remedy_언어통일_콘솔안내 L4 · 2026-12-09).
    assert!(
        out.contains(
            "\n  이 머신의 키로 열리지 않는다면, 다른 머신에서 만든 컨테이너입니다. \
             --org-key-file 로 열고 --extract-to 로 꺼내십시오"
        ),
        "{out}"
    );
    let (code, en) = run_in(
        "en",
        &[
            "restore",
            "--container",
            &lab.s("c.rq"),
            "--passphrase-file",
            &lab.s("pass.txt"),
            "--state-dir",
            &lab.s("state"),
            "--yes",
        ],
    );
    assert_eq!(code, 4, "{en}");
    assert!(
        en.contains(
            "\n  If this machine's key does not open it, the container was made on another \
             machine. Open it with --org-key-file and take the files out with --extract-to"
        ),
        "{en}"
    );
    assert_english(&en, &lab);
}

#[test]
fn an_organization_private_key_of_the_wrong_length_is_refused_in_the_screen_language() {
    // 조직 개인키는 32바이트다 — 길이가 틀리면 열어 보기 전에 입력 오류(4)로 멈추고, 그 글도 화면 언어다(목표
    // remedy_언어통일_콘솔안내 L4 · 2026-12-09).
    let lab = Lab::new("orgkey-len");
    make_container(
        &lab.path("c.rq"),
        vec![(lab.s("x").as_str(), b"x", serde_json::json!({}))],
        "맞는 말",
    );
    std::fs::write(lab.path("org.key"), b"short").unwrap();
    let key = lab.s("org.key");
    let container = lab.s("c.rq");
    let state = lab.s("state");
    let args = [
        "restore",
        "--container",
        &container,
        "--org-key-file",
        &key,
        "--state-dir",
        &state,
        "--yes",
    ];
    let (code, ko) = run(&args);
    assert_eq!(code, 4, "{ko}");
    assert!(
        ko.contains(&format!("{key}: 조직 개인키는 32바이트여야 합니다")),
        "{ko}"
    );
    let (code, en) = run_in("en", &args);
    assert_eq!(code, 4, "{en}");
    assert!(
        en.contains(&format!(
            "{key}: the organization private key must be 32 bytes"
        )),
        "{en}"
    );
    assert_english(&en, &lab);
}

#[test]
fn a_local_only_container_warns_that_a_reinstall_loses_it() {
    // 설계-03 §5 — 로컬 wrap 뿐이면 머신을 재설치하는 순간 열 수 없다.
    // 그 사실을 말하지 않으면 사용자는 백업이 있다고 믿는다.
    let lab = Lab::new("localonly");
    use remedy_core::quarantine::{ContentKey, Header};
    let ck = ContentKey::generate().unwrap();
    let mk = remedy_quarantine::MachineKey::load_or_create(&lab.path("state/machine.key")).unwrap();
    let header = Header {
        run_id: "01JTEST0000000000000000B".into(),
        created: "2026-08-21T00:00:00Z".into(),
        core_version: "0".into(),
        cipher: "xchacha20poly1305".into(),
        wraps: vec![mk.wrap(&ck).unwrap()],
    };
    let mut b = remedy_quarantine::Builder::new(header, "it");
    b.add(remedy_quarantine::Entry {
        kind: remedy_sdk::EntryKind::File,
        origin: lab.s("x.bin"),
        meta: serde_json::json!({}),
        content: b"x".to_vec(),
    });
    std::fs::write(lab.path("c.rq"), b.seal(&ck).unwrap()).unwrap();
    finished_journal(
        &lab.path("state"),
        "01JTEST0000000000000000B",
        &[&lab.s("x.bin")],
    );

    let (code, out) = run(&[
        "restore",
        "--container",
        &lab.s("c.rq"),
        "--state-dir",
        &lab.s("state"),
        "--yes",
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("재설치하면"), "경고가 없다\n{out}");
}
