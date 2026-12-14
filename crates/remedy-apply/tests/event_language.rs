//! `--events` 흐름의 글은 **화면 언어**를, 저널(`Record::Note`)의 글은 **한국어 그대로**를 따른다(2026-12-09 결정).
//!
//! 흐름과 저널에 같은 사실을 함께 적는 세 자리 — 복원 지점 실패(note) · 되돌린 정지(note) · 보호 대상 건너뜀
//! (skipped action 의 error). 라이브러리 시험은 아무도 언어를 정하지 않아 영어 화면으로 돈다
//! (`remedy_sdk::i18n::current` 의 기본값). 그래서 여기서는 흐름의 글이 영어이고 한글이 없는지, 저널의 같은
//! 줄은 그 영어 글과 다르고 한글을 담는지를 잰다 — 한국어 전문은 시험에 다시 쓰지 않는다.

use remedy_apply::{Event, Executor, Progress};
use remedy_journal::{Journal, Outcome, Record};
use remedy_platform::write::{
    FileMeta, FsRestore, KillPredicate, PlatformWrite, RegKeyIndex, RestoreReport, Target,
};
use remedy_platform::PlatformError;
use remedy_sdk::artifact::{Action, CoreInfo, Envelope, HostInfo, PlanBody, PlanEnvelope};
use remedy_sdk::catalog::{Op, Risk};
use std::cell::RefCell;
use std::path::PathBuf;

/// 술어가 지목하는 보호 대상 — PID 4 는 이름 · 경로와 무관하게 보호된다(`PROTECTED_PIDS`).
const PROTECTED: &str = r"C:\Windows\System32\ntoskrnl.exe";
/// 정지를 받지 않는 드라이버의 정의 키.
const DRIVER: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\RemedyEventsDrv";
/// 고위험 Op(`registry.delete_key`)이 지울 키 — 복원 지점을 먼저 시도하게 한다.
const EVIL_KEY: &str = r"HKCU\Software\RemedyEventsEvil";

/// 세 자리를 모두 지나게 하는 가짜 백엔드. 복원 지점은 기본 구현 그대로(만들지 않는다 — 언제나 실패).
struct Host {
    dir: PathBuf,
}

impl Host {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("remedy-apply-events-lang-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("work dir");
        Self { dir }
    }
    fn state(&self) -> PathBuf {
        self.dir.join("state")
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl PlatformWrite for Host {
    fn backend_name(&self) -> &'static str {
        "events-lang-host"
    }
    fn plan_restore(&self, dest: &str, meta: &FileMeta) -> RestoreReport {
        FsRestore.plan_restore(dest, meta)
    }
    fn quarantine_read(&self, path: &str) -> Result<(Vec<u8>, FileMeta), PlatformError> {
        FsRestore.quarantine_read(path)
    }
    fn restore_file(
        &self,
        dest: &str,
        content: &[u8],
        meta: &FileMeta,
    ) -> Result<RestoreReport, PlatformError> {
        FsRestore.restore_file(dest, content, meta)
    }
    fn destroy_file(&self, _path: &str) -> Result<(), PlatformError> {
        unreachable!("no file is destroyed here")
    }
    fn exists(&self, _path: &str) -> bool {
        false
    }

    // 키 백업 · 지우기 — 내용은 재지 않는다(복원 시험의 몫).
    fn registry_key_read(&self, _key: &str) -> Result<(Vec<u8>, RegKeyIndex), PlatformError> {
        Ok((b"key".to_vec(), RegKeyIndex::default()))
    }
    fn registry_key_exists(&self, _key: &str) -> bool {
        true
    }
    fn registry_key_delete(&self, _key: &str) -> Result<(), PlatformError> {
        Ok(())
    }

    // 술어가 무엇이든 보호 대상 하나만 지목한다 — 실행기가 걸러 내 아무것도 죽이지 않는다.
    fn processes_matching(&self, _p: &KillPredicate) -> Result<Vec<Target>, PlatformError> {
        Ok(vec![Target {
            pid: 4,
            image_path: PROTECTED.to_string(),
            cmdline: "evil".to_string(),
        }])
    }

    // 드라이버는 정지를 받지 않고, 뒤따르는 사용 안 함도 실패한다 — 받아 둔 정지가 실패로 되돌려진다.
    fn service_running(&self, _target: &str) -> bool {
        true
    }
    fn service_stop(&self, _target: &str) -> Result<(), PlatformError> {
        Err(PlatformError::NotStoppable(
            "sc.exe stop failed (exit code 1052)".into(),
        ))
    }
    fn service_disable(&self, _target: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Refused("sc.exe config failed".into()))
    }
}

/// `--events` 가 내보내는 이벤트를 JSON 그대로 모은다.
#[derive(Default)]
struct Events(RefCell<Vec<serde_json::Value>>);

impl Progress for Events {
    fn emit(&self, event: &Event<'_>) {
        self.0
            .borrow_mut()
            .push(serde_json::to_value(event).expect("event serializes"));
    }
}

fn act(seq: u32, op: Op, target: Option<&str>) -> Action {
    Action {
        seq,
        op,
        target: target.map(str::to_string),
        r#match: None,
        max_targets: None,
        max_retries: None,
        max_children: None,
        max_depth: None,
        include_descendants: None,
        sha256: None,
        size: None,
        strip: None,
        because: vec!["e#0".into()],
        backup: None,
        reversible: op.info().reversible,
        risk: Risk::Medium,
        user_impact: None,
    }
}

fn plan_of(run: &str, actions: Vec<Action>) -> PlanEnvelope {
    Envelope {
        schema_version: 1,
        kind: remedy_sdk::artifact::ArtifactKind::Plan,
        run_id: run.to_string(),
        created: "2026-12-09T00:00:00Z".into(),
        host: HostInfo {
            hostname: "T".into(),
            os: "windows".into(),
            version: "10".into(),
            arch: "amd64".into(),
        },
        core: CoreInfo {
            version: "0".into(),
            build: "dev".into(),
        },
        plugins: Vec::new(),
        body: PlanBody {
            actions,
            verdicts: vec!["g0".into()],
            observation: Default::default(),
            deferred: Vec::new(),
            verify_after_reboot: false,
            submit_hint: None,
            scan_roots: Vec::new(),
        },
    }
}

fn hangul(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(c,
            '\u{1100}'..='\u{11FF}' | '\u{3130}'..='\u{318F}' | '\u{A960}'..='\u{A97F}'
            | '\u{AC00}'..='\u{D7A3}' | '\u{D7B0}'..='\u{D7FF}')
    })
}

// ── 흐름에서 그 자리의 글을 고른다

fn note_text(v: &serde_json::Value) -> Option<String> {
    (v["event"] == "note").then(|| v["text"].as_str().unwrap_or_default().to_string())
}

fn skipped_error(v: &serde_json::Value) -> Option<String> {
    (v["event"] == "action" && v["outcome"] == "skipped")
        .then(|| v["error"].as_str().unwrap_or_default().to_string())
}

// ── 저널에서 같은 사실의 줄을 고른다 — 한국어 글을 쓰지 않고 자리로 고른다

fn notes(records: &[Record]) -> Vec<String> {
    records
        .iter()
        .filter_map(|r| match r {
            Record::Note { text } => Some(text.clone()),
            _ => None,
        })
        .collect()
}

/// 복원 지점 실패 — 그 회차의 note 는 이것 하나다.
fn the_only_note(records: &[Record]) -> Option<String> {
    match notes(records).as_slice() {
        [one] => Some(one.clone()),
        _ => None,
    }
}

/// 보호 대상 건너뜀 — 그 PID 와 경로를 담은 note(정지 단계를 건너뛴 note 는 PID 를 담지 않는다).
fn the_protected_note(records: &[Record]) -> Option<String> {
    let mark = format!("PID 4 '{PROTECTED}'");
    notes(records).into_iter().find(|t| t.contains(&mark))
}

/// 되돌린 정지 — seq 1 을 실패로 다시 적는 결과 바로 앞의 note.
fn the_note_before_the_revert(records: &[Record]) -> Option<String> {
    records.windows(2).find_map(|w| match w {
        [Record::Note { text }, Record::Outcome {
            seq: 1,
            outcome: Outcome::Failed { .. },
        }] => Some(text.clone()),
        _ => None,
    })
}

struct Case {
    name: &'static str,
    actions: Vec<Action>,
    /// 흐름에서 이 자리의 글을 고른다.
    shown: fn(&serde_json::Value) -> Option<String>,
    /// 영어 화면의 흐름에 나와야 할 글 — 그 하나뿐이다.
    english: String,
    /// 저널에서 같은 사실의 줄을 고른다.
    journal: fn(&[Record]) -> Option<String>,
}

#[test]
fn event_stream_texts_follow_the_screen_language_while_the_journal_keeps_korean() {
    assert_eq!(
        remedy_sdk::i18n::current(),
        remedy_sdk::i18n::Lang::En,
        "library tests run with the English screen"
    );

    // 복원 지점 실패의 오류 칸은 같은 연산으로 얻는다(이 백엔드의 기본 구현 — 화면 언어를 따른다).
    let e = PlatformWrite::create_restore_point(&Host::new("probe"), "remedy-probe")
        .expect_err("this backend does not create restore points")
        .to_string();

    let mut kill = act(1, Op::ProcessKill, None);
    kill.r#match = Some(serde_json::json!({ "cmdline_contains": "evil" }));

    let cases = [
        Case {
            name: "restore-point",
            actions: vec![act(1, Op::RegistryDeleteKey, Some(EVIL_KEY))],
            shown: note_text,
            english: format!("could not create a restore point (the treatment continues): {e}"),
            journal: the_only_note,
        },
        Case {
            name: "protected",
            actions: vec![kill],
            shown: skipped_error,
            english: format!("seq 1: PID 4 '{PROTECTED}' is protected, so it was not terminated"),
            journal: the_protected_note,
        },
        Case {
            name: "revert-stop",
            actions: vec![
                act(1, Op::ServiceStop, Some(DRIVER)),
                act(2, Op::ServiceDisable, Some(DRIVER)),
            ],
            shown: note_text,
            english: "seq 1: the disable on the same target did not finish, so the driver that \
                      did not accept the stop is turned back into a failure"
                .to_string(),
            journal: the_note_before_the_revert,
        },
    ];

    for c in cases {
        let host = Host::new(c.name);
        let ev = Events::default();
        let rep = Executor::new(&host, host.state())
            .with_progress(&ev)
            .with_clock("2026-12-09T00:00:00Z")
            .apply(&plan_of(c.name, c.actions))
            .unwrap_or_else(|e| panic!("{}: apply: {e}", c.name));

        // (a) 흐름 — 그 자리의 글은 영어 하나이고 한글이 없다.
        let shown: Vec<String> = ev.0.borrow().iter().filter_map(c.shown).collect();
        assert_eq!(
            shown,
            vec![c.english.clone()],
            "{}: {:?}",
            c.name,
            ev.0.borrow()
        );
        assert!(
            !hangul(&shown[0]),
            "{}: Hangul on the event stream: {}",
            c.name,
            shown[0]
        );

        // (b) 저널 — 같은 사실의 줄은 한국어 그대로다(영어 글과 다르고 한글을 담는다). 영어 글은 저널에 없다.
        let records = Journal::read(&rep.journal).expect("journal").records;
        let kept = (c.journal)(&records)
            .unwrap_or_else(|| panic!("{}: no journal note for it: {records:?}", c.name));
        assert_ne!(
            kept, c.english,
            "{}: the journal note turned English",
            c.name
        );
        assert!(
            hangul(&kept),
            "{}: the journal note lost its Korean: {kept}",
            c.name
        );
        assert!(
            !notes(&records).contains(&c.english),
            "{}: the English text reached the journal: {records:?}",
            c.name
        );
    }
}
