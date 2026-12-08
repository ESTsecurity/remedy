//! 평가기 의미 검증 (설계-02 §4·§5, 설계-09 P2).
//!
//! 여기서 가장 중요한 것은 **증거 그룹이 실제로 격리되는가** 다. 그룹이 새면
//! 서로 무관한 두 정상 소프트웨어의 조각이 합쳐져 감염 판정을 만든다.

use remedy_artifacts::{
    BootConfigRecord, FileRecord, Observations, PackageRecord, PersistenceRecord, Scope, WinTask,
};
use remedy_detect::{evaluate, Snapshot};
use remedy_sdk::artifact::{ArtifactsEnvelope, CoreInfo, HostInfo};
use remedy_sdk::catalog::{Platform, Subject};
use remedy_sdk::manifest::PluginManifest;

const ROOT: &str = "c:\\users\\t\\appdata\\local\\programs";

fn file(path: &str) -> FileRecord {
    FileRecord {
        path: path.into(),
        size: 10,
        mtime: "2026-08-20T00:00:00Z".into(),
        ctime: None,
        sha256: None,
        signature: None,
        version: None,
        zone: None,
        streams: Vec::new(),
        content_ref: None,
        package: String::new(),
        package_match: String::new(),
    }
}

fn task(name: &str, dir: &str) -> PersistenceRecord {
    PersistenceRecord {
        id: format!("\\Microsoft\\Windows\\{name}"),
        name: name.into(),
        enabled: true,
        trigger: vec!["logon".into()],
        command: "c:\\program files\\nodejs\\node.exe".into(),
        // 설계-02 §4 예시의 정규식 `(?i)\.js(\s|$)` 은 .js 뒤에 공백이나 문자열 끝을
        // 요구한다. 따옴표로 감싼 인자(`"...main.js" --run`)는 그 룰이 놓친다.
        // 룰의 성질이지 엔진의 문제가 아니므로, 여기서는 룰이 기대하는 형태를 쓴다.
        args: format!("{dir}\\main.js --run"),
        principal: Some("SYSTEM".into()),
        source: format!("c:\\windows\\system32\\tasks\\microsoft\\windows\\{name}"),
        linux: None,
        win: Some(WinTask {
            task: remedy_artifacts::record::WinTaskFields {
                register_path: "\\Microsoft\\Windows\\".into(),
                actions: vec!["exec".into()],
                run_level: None,
                working_directory: None,
                command_expanded: None,
                args_expanded: None,
            },
        }),
    }
}

fn scope() -> Scope {
    Scope::diagnostic(vec![ROOT.into()], Platform::Windows)
}

/// 두 subject 만 담은 관찰. `Observations` 는 subject 키 맵이라 구조체
/// 리터럴로 쓸 수 없다 — subject 가 늘어도 시험이 따라 늘지 않게 하려는 것이
/// 그 모양의 목적이다.
fn observations(files: Vec<FileRecord>, persistence: Vec<PersistenceRecord>) -> Observations {
    let mut o = Observations::default();
    o.put(Subject::File, &files);
    o.put(Subject::Persistence, &persistence);
    o
}

fn snapshot(obs: Observations) -> ArtifactsEnvelope {
    remedy_artifacts::assemble(
        "r".into(),
        "2026-08-20T00:00:00Z".into(),
        HostInfo {
            hostname: "H".into(),
            os: "windows".into(),
            version: "10".into(),
            arch: "amd64".into(),
        },
        CoreInfo {
            version: "0".into(),
            build: "d".into(),
        },
        &scope(),
        obs,
    )
}

/// EvilAI 형태의 룰. 작업이 가리킨 폴더 안에서만 페이로드를 찾는다.
const MANIFEST: &str = r#"
schema_version: 1
id: sample
version: 0.1.0
min_core: "1.0.0"
platforms: [windows]
name: { ko: "예시", en: "Sample" }
scan_roots: ["c:\\users\\t\\appdata\\local\\programs"]
subjects: [persistence, file]
detect:
  - id: task
    subject: persistence
    where:
      all:
        - { field: command, op: matches, value: "(?i)\\\\node\\.exe$" }
        - { field: args,    op: matches, value: "(?i)\\.js(\\s|$)" }
    capture:
      script_path: "args | first_path"
      payload_dir: "${script_path} | dirname"
  - id: payload
    subject: file
    from: "${task.payload_dir}"
    where:
      - { field: path, op: ends_with, value: "\\evil.js" }
verdict:
  require: "task and payload"
"#;

fn manifest(yaml: &str) -> PluginManifest {
    serde_yaml_ng::from_str(yaml).expect("매니페스트 파싱")
}

// ─────────────────────────────────────────── 부팅 구성

/// 안전 모드가 **막혔다**는 것을 룰이 근거로 쓸 수 있는가.
///
/// 이 자리는 오래 비어 있었다. 카탈로그에 `boot_config` subject 와
/// `safeboot_available` 필드가 있었지만 **그것을 보는 룰도 시험도 없었고**,
/// 관측 쪽은 접근 거부를 "없다" 로 접고 있어 잠긴 기계와 지워진 기계가 같은
/// 값을 냈다. 관측이 갈라진 지금, 룰이 그 값에 닿는지를 여기서 잰다.
const BOOT_MANIFEST: &str = r#"
schema_version: 1
id: safeboot-blocked
version: 0.1.0
min_core: "1.0.0"
platforms: [windows]
name: { ko: "안전 모드 차단", en: "safe mode blocked" }
scan_roots: ["c:\\users\\t\\appdata\\local\\programs"]
subjects: [boot_config]
detect:
  - id: blocked
    subject: boot_config
    where:
      - { field: safeboot_available, op: equals, value: "unreadable" }
verdict:
  require: "blocked"
"#;

fn boot(safeboot: &str) -> BootConfigRecord {
    BootConfigRecord {
        entry: "{current}".into(),
        recoveryenabled: "unknown".into(),
        safeboot_available: safeboot.into(),
    }
}

/// **범위가 subject 를 가른다.** `assemble` 은 `scope.subjects` 에 없는 subject 를
/// 스냅샷에 담지 않는다 — 선언한 것만 보는 상한이다(설계-02 §8). 진단 범위는
/// `file`·`persistence` 둘뿐이므로 부팅 구성을 재려면 그것을 선언해야 한다.
fn boot_scope() -> Scope {
    let mut s = scope();
    s.subjects.push(Subject::BootConfig);
    s
}

fn boot_snapshot(safeboot: &str) -> ArtifactsEnvelope {
    let mut o = Observations::default();
    o.put(Subject::BootConfig, &[boot(safeboot)]);
    remedy_artifacts::assemble(
        "r".into(),
        "2026-08-20T00:00:00Z".into(),
        HostInfo {
            hostname: "H".into(),
            os: "windows".into(),
            version: "10".into(),
            arch: "amd64".into(),
        },
        CoreInfo {
            version: "0".into(),
            build: "d".into(),
        },
        &boot_scope(),
        o,
    )
}

#[test]
fn a_rule_can_see_that_safe_mode_is_locked() {
    let env = boot_snapshot("unreadable");
    let body = evaluate(
        &Snapshot::from_envelope(&env),
        &manifest(BOOT_MANIFEST),
        &boot_scope(),
    )
    .unwrap();
    assert_eq!(
        body.verdicts.len(),
        1,
        "잠긴 것을 판정하지 못했다: {:?}",
        body.verdicts
    );
}

// ─────────────────────────────────────────── 버전 비교

/// 취약 버전 점검의 모양 그대로다 — **수정판 미만이면 취약**.
///
/// `browser_extension.version` 을 고른 이유는 그것이 지금 **채워지는 유일한
/// 버전 필드**라는 데 있다(`Subject::fields`). PHP 바이너리의 버전은 아직
/// 필드가 없어 이 연산자로 닿지 못한다 — 그 자리는 PE 버전 필드가 필요하다.
const VERSION_MANIFEST: &str = r#"
schema_version: 1
id: vulnerable-extension
version: 0.1.0
min_core: "1.0.0"
platforms: [windows]
kind: check
name: { ko: "취약 확장", en: "vulnerable extension" }
scan_roots: ["c:\\users\\t\\appdata\\local\\programs"]
subjects: [browser_extension]
detect:
  - id: old
    subject: browser_extension
    where:
      all:
        - { field: ext_id,  op: equals,     value: "abc" }
        - { field: version, op: version_lt, value: "8.2.29" }
verdict:
  require: "old"
"#;

fn ext(version: &str) -> remedy_artifacts::BrowserExtensionRecord {
    remedy_artifacts::BrowserExtensionRecord {
        browser: "chrome".into(),
        profile: "Default".into(),
        ext_id: "abc".into(),
        name: "X".into(),
        version: version.into(),
        path: format!("{ROOT}\\abc"),
    }
}

fn ext_scope() -> Scope {
    let mut s = scope();
    s.subjects.push(Subject::BrowserExtension);
    s
}

fn ext_snapshot(version: &str) -> ArtifactsEnvelope {
    let mut o = Observations::default();
    o.put(Subject::BrowserExtension, &[ext(version)]);
    remedy_artifacts::assemble(
        "r".into(),
        "2026-08-20T00:00:00Z".into(),
        HostInfo {
            hostname: "H".into(),
            os: "windows".into(),
            version: "10".into(),
            arch: "amd64".into(),
        },
        CoreInfo {
            version: "0".into(),
            build: "d".into(),
        },
        &ext_scope(),
        o,
    )
}

fn ext_eval(version: &str) -> remedy_sdk::artifact::ScanBody {
    ext_eval_with(version, VERSION_MANIFEST)
}

fn ext_eval_with(version: &str, yaml: &str) -> remedy_sdk::artifact::ScanBody {
    let env = ext_snapshot(version);
    evaluate(
        &Snapshot::from_envelope(&env),
        &manifest(yaml),
        &ext_scope(),
    )
    .unwrap()
}

// ─────────────────────────────────────────── 확인 필요 (`verdict.unconfirmed` · 2026-11-09)

/// 위 룰에 **"있는데 고쳤는지 모른다"** 를 더한 모양 — 고친 판 이상이면 *확인 필요* 다.
fn review_manifest() -> String {
    VERSION_MANIFEST
        .replace("min_core: \"1.0.0\"", "min_core: \"1.3.0\"")
        .replace(
            "verdict:\n  require: \"old\"\n",
            "  - id: present\n    subject: browser_extension\n    where:\n      \
             - { field: ext_id, op: equals, value: \"abc\" }\n\
             verdict:\n  require: \"old\"\n  unconfirmed:\n    - when: \"present\"\n      \
             why: { ko: \"고친 빌드인지 가릴 근거가 없습니다\", en: \"no basis to tell a fixed build\" }\n",
        )
}

#[test]
fn an_unconfirmed_line_stands_only_where_no_verdict_does() {
    let yaml = review_manifest();
    // 고친 판 이상 — 판정은 서지 않고 *확인 필요* 가 선다.
    let body = ext_eval_with("8.2.30", &yaml);
    assert!(body.verdicts.is_empty(), "{:?}", body.verdicts);
    let notes = &body.observation.unconfirmed;
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert_eq!(notes[0].groups, vec!["g0".to_string()]);
    assert_eq!(
        notes[0].why_in(remedy_sdk::i18n::Lang::En),
        "no basis to tell a fixed build"
    );
    // 식이 짚는 규칙이 산출물에 실린다 — 화면이 그 규칙의 증거만 고른다(2026-11-11).
    assert_eq!(notes[0].rules, vec!["present".to_string()]);
    assert_eq!(body.verdict_rules, vec!["old".to_string()]);
    assert!(!body.observation.is_complete_for_check());

    // **찾은 것이 모르는 것보다 앞선다** — 판정이 선 그룹은 확인 필요로 세지 않는다.
    let body = ext_eval_with("8.2.28", &yaml);
    assert_eq!(body.verdicts.len(), 1);
    assert!(
        body.observation.unconfirmed.is_empty(),
        "{:?}",
        body.observation.unconfirmed
    );
}

#[test]
fn an_unconfirmed_line_naming_a_missing_rule_is_refused() {
    // 서지 않는 줄은 *확인 필요* 를 조용히 0 으로 만든다 — 평가에서도 막는다(린트는 건너뛸 수 있다).
    let yaml = review_manifest().replace("when: \"present\"", "when: \"ghost\"");
    let env = ext_snapshot("8.2.30");
    let err = evaluate(
        &Snapshot::from_envelope(&env),
        &manifest(&yaml),
        &ext_scope(),
    )
    .expect_err("없는 규칙을 가리켰다");
    assert!(err.to_string().contains("verdict.unconfirmed"), "{err}");
}

// ─────────────────────────────────────────── 찾은 줄의 문구 (`detect[].label` · 2026-11-13)

#[test]
fn a_rule_label_rides_on_the_evidence_it_found() {
    // 화면과 무인 배포가 같은 뜻을 읽는다 — 문구는 그 규칙이 낸 증거에 실린다. 판정은 그대로다.
    let yaml = VERSION_MANIFEST
        .replace("min_core: \"1.0.0\"", "min_core: \"1.13.0\"")
        .replace(
            "        - { field: version, op: version_lt, value: \"8.2.29\" }\n",
            "        - { field: version, op: version_lt, value: \"8.2.29\" }\n    \
             label: { ko: \"고치기 전 판 — CVE-0000-0001\", en: \"unfixed build - CVE-0000-0001\" }\n",
        );
    assert!(yaml.contains("label: {"), "{yaml}");
    let body = ext_eval_with("8.2.28", &yaml);
    assert_eq!(body.verdicts.len(), 1);
    let label = body.evidence[0]
        .label
        .as_ref()
        .expect("문구가 증거에 실린다");
    assert_eq!(label["en"], "unfixed build - CVE-0000-0001");
    assert_eq!(label["ko"], "고치기 전 판 — CVE-0000-0001");

    // 문구가 없는 규칙의 증거에는 키도 없다 — 전의 산출물과 한 글자도 같다.
    let plain = ext_eval("8.2.28");
    assert!(plain.evidence[0].label.is_none());
    let json = serde_json::to_string(&plain.evidence[0]).expect("직렬화");
    assert!(!json.contains("\"label\""), "{json}");
}

#[test]
fn a_rule_without_unconfirmed_writes_the_same_observation() {
    // 이 칸이 없는 룰은 전과 한 글자도 같다 — 산출물에 키조차 나오지 않는다(불변식 I1).
    let body = ext_eval("8.2.30");
    assert!(body.observation.unconfirmed.is_empty());
    let json = serde_json::to_string(&body.observation).unwrap();
    assert!(!json.contains("unconfirmed"), "{json}");
}

#[test]
fn version_lt_finds_what_lt_could_not() {
    // `8.2.9` 는 수로 읽히지 않아 `lt` 가 *"견줄 수 없습니다"* 로 끝났고,
    // 두 자리로 줄여 적으면 `8.10 < 8.9` 가 되어 **순서가 뒤집혔다**.
    for vulnerable in ["8.2.28", "8.2.9", "8.1.99", "7.9.9", "8.2", "8.02.28"] {
        let body = ext_eval(vulnerable);
        assert!(body.issues.is_empty(), "{vulnerable}: {:?}", body.issues);
        assert_eq!(
            body.verdicts.len(),
            1,
            "{vulnerable} 를 취약으로 보지 못했다"
        );
    }
}

#[test]
fn the_fixed_release_and_anything_newer_is_not_vulnerable() {
    // 성분 수가 달라도 같아야 한다 — 공급사가 `8.2.29` 로 적고 설치본이
    // `8.2.29.0` 으로 보고하면 수정된 기계가 취약으로 나간다.
    for safe in ["8.2.29", "8.2.29.0", "8.2.30", "8.3.0", "9.0.0", "8.2.290"] {
        let body = ext_eval(safe);
        assert!(body.issues.is_empty(), "{safe}: {:?}", body.issues);
        assert!(body.verdicts.is_empty(), "{safe} 를 취약으로 봤다");
    }
}

#[test]
fn a_tail_is_reported_not_guessed() {
    // `8.4.0RC1` 은 `8.4.0` 보다 낮고 `8.2.29-1ubuntu1` 은 `8.2.29` 보다 높다.
    // **조용히 거짓을 내면 취약한 기계가 양호로 나간다** — 어느 쪽인지 모르면
    // 사람이 보게 해야 한다.
    for tail in ["8.2.28-1ubuntu1", "8.2.0RC1", "8.2.28-dev"] {
        let body = ext_eval(tail);
        assert!(body.verdicts.is_empty(), "{tail} 로 판정을 세웠다");
        assert_eq!(body.issues.len(), 1, "{tail}: {:?}", body.issues);
        let i = &body.issues[0];
        assert!(
            i.contains(tail) && i.contains("버전으로 읽지 못했습니다"),
            "관측된 값을 짚지 않았다: {i}"
        );
        // 룰이 적은 값은 버전이다. 그쪽을 짚으면 고칠 자리를 잘못 말한다 —
        // 작성자는 고칠 것이 없는 줄을 고치려 든다.
        assert!(!i.contains("룰이 적은"), "고칠 자리를 잘못 짚었다: {i}");

        // **주의 줄만으로는 모자랐다** (실측 2026-10-27). 화면이 *"버전으로
        // 읽지 못했습니다"* 와 *"취약한 곳을 찾지 못했습니다"* 를 한 번에
        // 말하고 **종료 0** 으로 나갔다 — 무인 배포는 그 줄이 실린 stderr 를
        // 버린다. 관측에 남아야 종료 6 이 된다.
        assert_eq!(
            body.observation.unreadable_versions,
            vec![tail.to_string()],
            "{tail} 이 관측에 남지 않았다 — 종료 0 이 나간다"
        );
        assert!(!body.observation.is_complete(), "{tail}: 완전하다고 했다");
        assert!(
            !body.observation.is_complete_for_check(),
            "{tail}: 점검도 면제가 아니다"
        );
        // 재지 못한 것은 **버전**이다. YARA 칸에 들어가면 화면이 *"YARA 규칙을
        // 평가하지 못했습니다"* 라고 잘못 지목한다.
        assert!(
            body.observation.unevaluated_rules.is_empty(),
            "{tail} 을 YARA 칸에 넣었다"
        );
    }
}

#[test]
fn a_version_written_without_quotes_is_refused_at_evaluation_too() {
    // **린트만으로는 모자랐다** — `scan` 은 린트를 돌리지 않는다. YAML 이
    // 따옴표 없는 `8.10` 을 실수로 읽어 `8.1` 로 도착하고, `is_version("8.1")` 이
    // 참이라 비교를 그냥 지났다: `8.9 < 8.10` 인 취약한 기계가 **진단 한 줄 없이
    // 종료 0** 으로 나갔다(실측 2026-10-27 · 적대 검증 high).
    let y = VERSION_MANIFEST.replace("value: \"8.2.29\"", "value: 8.10");
    let env = ext_snapshot("8.9");
    let body = evaluate(&Snapshot::from_envelope(&env), &manifest(&y), &ext_scope()).unwrap();
    assert!(body.verdicts.is_empty(), "망가진 리터럴로 판정을 세웠다");
    assert!(
        !body.observation.is_complete(),
        "따옴표 없는 리터럴을 조용히 지났다 — 종료 0 이 나간다"
    );
    assert_eq!(body.observation.unreadable_versions.len(), 1);
    assert!(
        body.observation.unreadable_versions[0].starts_with("version: "),
        "라벨이 자리를 짚지 않았다: {:?}",
        body.observation.unreadable_versions
    );
    assert_eq!(body.issues.len(), 1, "{:?}", body.issues);
    assert!(
        body.issues[0].contains("따옴표"),
        "고칠 길을 말하지 않았다: {}",
        body.issues[0]
    );
    // 한국어 줄은 영어 짝이 생기기 전의 바이트 그대로이고(`scan.json` 에 실리는 줄), 영어 화면에는 짝이 있다.
    assert_eq!(
        body.issues[0],
        "'version' 에 걸린 version_lt 의 값을 버전으로 읽지 못했습니다 — 룰이 따옴표 없이 \
         적어 YAML 이 실수로 읽었습니다. 엔진에 도착한 값은 '8.1' 이고 \
         뒤의 0 은 돌아오지 않습니다. `value: \"8.10\"` 처럼 따옴표로 감싸야 \
         합니다"
    );
    assert_english_twins(&body);
    let en = body.line_in(&body.issues[0], remedy_sdk::i18n::Lang::En);
    assert!(
        en.contains("version_lt") && en.contains("'8.1'") && en.contains("`value: \"8.10\"`"),
        "영어 짝이 연산자 · 도착한 값 · 고칠 길을 말하지 않는다: {en}"
    );

    // **음성 대조.** 따옴표를 치면 의도한 대로 취약이다.
    let ok = VERSION_MANIFEST.replace("value: \"8.2.29\"", "value: \"8.10\"");
    let body = evaluate(&Snapshot::from_envelope(&env), &manifest(&ok), &ext_scope()).unwrap();
    assert!(body.observation.is_complete(), "{:?}", body.issues);
    assert_eq!(body.verdicts.len(), 1, "8.9 < 8.10 을 놓쳤다");
    // 정수도 왕복한다.
    let int = VERSION_MANIFEST.replace("value: \"8.2.29\"", "value: 9");
    let body = evaluate(
        &Snapshot::from_envelope(&env),
        &manifest(&int),
        &ext_scope(),
    )
    .unwrap();
    assert!(body.observation.is_complete(), "{:?}", body.issues);
    assert_eq!(body.verdicts.len(), 1, "8.9 < 9 를 놓쳤다");
}

#[test]
fn version_gt_compares_in_the_other_direction() {
    // **적대 검증(medium)**: `version_gt` 의 방향을 재는 시험이 없어 Greater 를
    // Less 로 바꿔도 전부 초록이었다.
    let y = VERSION_MANIFEST.replace("op: version_lt", "op: version_gt");
    for (v, want) in [("8.2.30", 1usize), ("8.2.29", 0), ("8.2.28", 0)] {
        let env = ext_snapshot(v);
        let body = evaluate(&Snapshot::from_envelope(&env), &manifest(&y), &ext_scope()).unwrap();
        assert_eq!(body.verdicts.len(), want, "version_gt 8.2.29 에 {v}");
    }
}

#[test]
fn an_empty_version_does_not_leave_the_reason_line_dangling() {
    // 관측된 값이 **비어 있으면**(설치본이 `version` 을 비워 둔다) 사유 줄의 끝이
    // 빈 채로 나간다 — `YARA 규칙 1개를 평가하지 못했습니다: ` 를 막으려고 지은
    // `yara_label` 과 같은 규율이다. 읽는 사람이 무엇이 문제인지 알 수 없다.
    let body = ext_eval("");
    assert_eq!(
        body.observation.unreadable_versions,
        vec!["version: \"\"".to_string()],
        "빈 값을 그대로 적었다"
    );
    assert!(!body.observation.is_complete());
    // **두 언어를 다 잰다.** `reasons()` 는 주위 언어(`i18n::current()`)를 따르므로
    // 한쪽만 재면 시험 프로세스의 기본 언어에 결과가 달린다.
    for lang in [remedy_sdk::i18n::Lang::Ko, remedy_sdk::i18n::Lang::En] {
        let reason = body
            .observation
            .reasons_in(lang)
            .into_iter()
            .find(|r| r.contains("version: \"\""))
            .unwrap_or_else(|| panic!("{lang:?}: 사유 줄이 없다"));
        // 사유 줄이 끝에서 끊기지 않는다.
        assert!(
            reason.trim_end().ends_with('"'),
            "{lang:?}: 끝이 비었다: {reason}"
        );
    }
}

#[test]
fn a_version_that_reads_leaves_the_observation_complete() {
    // **음성 대조.** 늘 불완전을 내면 모든 버전 점검이 6 으로 나가 쓸 수 없다.
    for ok in ["8.2.28", "8.2.29", "8.2.30"] {
        let body = ext_eval(ok);
        assert!(
            body.observation.unreadable_versions.is_empty(),
            "{ok}: {:?}",
            body.observation.unreadable_versions
        );
        assert!(body.observation.is_complete(), "{ok}: 불완전이라 했다");
    }
}

#[test]
fn a_locked_machine_and_a_wiped_one_are_not_the_same_evidence() {
    // **이것이 관측을 가른 이유다.** 둘 다 "안전 모드를 못 쓴다" 이지만
    // 무엇을 봤는지가 다르고, 룰은 그 차이에 걸 수 있어야 한다.
    for other in ["no", "partial", "yes", "unknown"] {
        let env = boot_snapshot(other);
        let body = evaluate(
            &Snapshot::from_envelope(&env),
            &manifest(BOOT_MANIFEST),
            &scope(),
        )
        .unwrap();
        assert!(
            body.verdicts.is_empty(),
            "'{other}' 를 'unreadable' 룰이 잡았다"
        );
    }
}

// ─────────────────────────────────────────── 증거 그룹

#[test]
fn two_parents_make_two_isolated_groups() {
    // 작업 2건 -> 그룹 2개. 각 그룹은 **자기 payload_dir 안에서만** 자식을 평가한다.
    let a = format!("{ROOT}\\app-a");
    let b = format!("{ROOT}\\app-b");
    let env = snapshot(observations(
        vec![
            file(&format!("{a}\\evil.js")),
            file(&format!("{b}\\clean.js")),
        ],
        vec![task("A", &a), task("B", &b)],
    ));

    let body = evaluate(
        &Snapshot::from_envelope(&env),
        &manifest(MANIFEST),
        &scope(),
    )
    .unwrap();

    assert_eq!(body.groups.len(), 2, "부모 2건이면 그룹 2개");
    assert_eq!(
        body.verdicts.len(),
        1,
        "evil.js 가 있는 그룹만 판정을 통과해야 한다"
    );

    let passed = body.groups.iter().find(|g| g.verdict).expect("통과한 그룹");
    assert_eq!(
        passed.captures.get("task.payload_dir").unwrap(),
        &a,
        "통과한 그룹의 payload_dir 은 A 여야 한다"
    );
    // 통과한 그룹의 payload 증거는 전부 app-a 안에 있어야 한다.
    let payload_paths: Vec<&str> = passed
        .evidence
        .iter()
        .filter_map(|id| body.evidence.iter().find(|x| &x.id == id))
        .filter(|e| e.rule == "payload")
        .filter_map(|e| e.target["path"].as_str())
        .collect();
    assert_eq!(payload_paths.len(), 1, "payload 증거가 하나여야 한다");
    assert!(
        payload_paths[0].contains("app-a"),
        "그룹 경계를 넘은 증거가 있다: {payload_paths:?}"
    );
}

#[test]
fn child_is_not_evaluated_when_parent_misses() {
    // 부모가 0건이면 자식은 평가하지 않는다. 오류가 아니라 미매치다.
    let env = snapshot(observations(
        vec![file(&format!("{ROOT}\\app-a\\evil.js"))],
        vec![],
    ));
    let body = evaluate(
        &Snapshot::from_envelope(&env),
        &manifest(MANIFEST),
        &scope(),
    )
    .unwrap();
    assert!(body.verdicts.is_empty());
    assert!(
        !body.evidence.iter().any(|e| e.rule == "payload"),
        "부모 없이 자식이 평가되면 안 된다"
    );
}

#[test]
fn verdict_needs_both_rules_in_the_same_group() {
    // 작업은 A 를 가리키는데 evil.js 는 B 에 있다. 어느 그룹도 성립하지 않아야 한다.
    let a = format!("{ROOT}\\app-a");
    let b = format!("{ROOT}\\app-b");
    let env = snapshot(observations(
        vec![file(&format!("{b}\\evil.js"))],
        vec![task("A", &a)],
    ));
    let body = evaluate(
        &Snapshot::from_envelope(&env),
        &manifest(MANIFEST),
        &scope(),
    )
    .unwrap();
    assert!(
        body.verdicts.is_empty(),
        "그룹 밖의 증거로 판정이 성립하면 안 된다"
    );
}

// ─────────────────────────────────────────── 상한

#[test]
fn derived_path_outside_scan_roots_excludes_the_group() {
    // 파생 경로는 공격자가 영향을 줄 수 있는 값이다. 상한을 넘으면 경고가 아니라 제외다.
    let outside = "c:\\windows\\temp\\x";
    let env = snapshot(observations(
        vec![file(&format!("{outside}\\evil.js"))],
        vec![task("A", outside)],
    ));
    let body = evaluate(
        &Snapshot::from_envelope(&env),
        &manifest(MANIFEST),
        &scope(),
    )
    .unwrap();

    assert!(
        body.verdicts.is_empty(),
        "제외된 그룹은 판정을 통과할 수 없다"
    );
    let g = &body.groups[0];
    assert!(g.excluded_reason.is_some(), "제외 사유가 남아야 한다");
    assert!(
        g.excluded_reason.as_ref().unwrap().contains("scan_roots"),
        "사유가 상한 위반임을 밝혀야 한다: {:?}",
        g.excluded_reason
    );
}

// ─────────────────────────────────────────── 결정성 · 정규화

#[test]
fn evaluation_is_byte_identical_across_runs() {
    // 결정성이 없으면 계획 비교 회귀 검증이 성립하지 않는다 (설계-09 P2).
    let a = format!("{ROOT}\\app-a");
    let env = snapshot(observations(
        vec![file(&format!("{a}\\evil.js"))],
        vec![task("A", &a)],
    ));
    let s = Snapshot::from_envelope(&env);
    let m = manifest(MANIFEST);
    let one = serde_json::to_string(&evaluate(&s, &m, &scope()).unwrap()).unwrap();
    let two = serde_json::to_string(&evaluate(&s, &m, &scope()).unwrap()).unwrap();
    assert_eq!(one, two);
}

#[test]
fn decomposed_hangul_path_still_matches() {
    // 외부 매체를 거친 파일명이 NFD 로 들어오는 경우가 실제로 있다.
    use unicode_normalization::UnicodeNormalization;
    let dir = format!("{ROOT}\\한글폴더");
    let nfd_dir: String = dir.nfd().collect();
    let env = snapshot(observations(
        vec![file(&format!("{dir}\\evil.js"))],
        vec![task("A", &nfd_dir)],
    ));
    let body = evaluate(
        &Snapshot::from_envelope(&env),
        &manifest(MANIFEST),
        &scope(),
    )
    .unwrap();
    assert_eq!(
        body.verdicts.len(),
        1,
        "NFD 로 들어온 한글 경로가 NFC 파일과 같은 트리로 인식되어야 한다"
    );
}

// ─────────────────────────────────────────── DAG

#[test]
fn cyclic_reference_is_rejected() {
    let yaml = MANIFEST.replace(
        "  - id: task\n    subject: persistence",
        "  - id: task\n    subject: persistence\n    from: \"${payload.dir}\"",
    );
    let env = snapshot(Observations::default());
    let e = evaluate(&Snapshot::from_envelope(&env), &manifest(&yaml), &scope()).unwrap_err();
    assert!(e.0.ko().contains("순환"), "순환 참조를 지목해야 한다: {e}");
}

#[test]
fn reference_to_missing_rule_is_rejected() {
    let yaml = MANIFEST.replace("${task.payload_dir}", "${nope.dir}");
    let env = snapshot(Observations::default());
    let e = evaluate(&Snapshot::from_envelope(&env), &manifest(&yaml), &scope()).unwrap_err();
    assert!(e.0.ko().contains("nope"), "없는 규칙을 지목해야 한다: {e}");
}

#[test]
fn verdict_referencing_missing_rule_is_rejected() {
    // 조용히 두면 "왜 안 잡히는가" 의 원인이 보이지 않는다.
    let yaml = MANIFEST.replace(
        "require: \"task and payload\"",
        "require: \"task and ghost\"",
    );
    let env = snapshot(Observations::default());
    let e = evaluate(&Snapshot::from_envelope(&env), &manifest(&yaml), &scope()).unwrap_err();
    assert!(e.0.ko().contains("ghost"), "{e}");
}

// ─────────────────────────────────────────── 연산자

#[test]
fn p2_operators_work() {
    let five = r#"
schema_version: 1
id: ops
version: 0.1.0
min_core: "1.0.0"
platforms: [windows]
name: { en: "ops" }
scan_roots: ["c:\\users\\t\\appdata\\local\\programs"]
subjects: [file]
detect:
  - id: eq
    subject: file
    where: [{ field: path, op: equals,      value: "C:\\Users\\T\\AppData\\Local\\Programs\\app-a\\evil.js" }]
  - id: ct
    subject: file
    where: [{ field: path, op: contains,    value: "APP-A" }]
  - id: sw
    subject: file
    where: [{ field: path, op: starts_with, value: "C:\\Users" }]
  - id: ew
    subject: file
    where: [{ field: path, op: ends_with,   value: ".JS" }]
  - id: mt
    subject: file
    where: [{ field: path, op: matches,     value: "(?i)evil\\.js$" }]
verdict:
  require: "eq and ct and sw and ew and mt"
"#;
    let env = snapshot(observations(
        vec![file(&format!("{ROOT}\\app-a\\evil.js"))],
        vec![],
    ));
    let body = evaluate(&Snapshot::from_envelope(&env), &manifest(five), &scope()).unwrap();
    assert_eq!(
        body.verdicts.len(),
        1,
        "Windows 에서 다섯 연산자가 모두 대소문자를 무시하고 매치해야 한다: {:?}",
        body.issues
    );
}

#[test]
fn every_operator_the_catalog_calls_available_actually_evaluates() {
    // **카탈로그가 "쓸 수 있다" 고 말한 연산자는 실제로 돌아야 한다.** 하나를
    // 빠뜨리면 린트를 통과한 룰이 평가에서 조용히 미매치가 되고, 작성자는
    // 이유를 알 수 없다. 목록을 손으로 적지 않는 이유는 게이트가 올라갈 때마다
    // 이 시험이 거짓말을 시작하기 때문이다.
    use remedy_sdk::catalog::Operator;

    let a = format!("{ROOT}\\app-a");
    let env = snapshot(observations(
        vec![file(&format!("{a}\\evil.js"))],
        vec![task("A", &a)],
    ));
    let snap = Snapshot::from_envelope(&env);

    for op in Operator::ALL {
        if op.info().implemented_in > remedy_sdk::IMPLEMENTED_THROUGH {
            continue;
        }
        // 연산자마다 값의 모양이 다르다. 여기서 재는 것은 "맞는가" 가 아니라
        // "평가되는가" 이므로 매치 여부는 보지 않는다.
        let value = match op {
            Operator::Exists => String::new(),
            Operator::In => "[\"a\", \"b\"]".into(),
            Operator::Gt | Operator::Lt => "1".into(),
            Operator::VersionLt | Operator::VersionGt => "\"1.0\"".into(),
            // **모양이 맞는 값을 줘야 그 길을 지난다.** `"evil"` 로는
            // `is_pkg_version` 이 거절해 비교 코드가 한 번도 돌지 않고,
            // 그러면 이 시험은 배선만 보고 통과한다.
            Operator::PkgVersionLt => "\"1.0-1ubuntu2\"".into(),
            Operator::RpmVersionLt => "\"0:8.0.30-8.el9_8.1\"".into(),
            Operator::ApkVersionLt => "\"10.3_p1-r2\"".into(),
            Operator::Yara => "\"rules/x.yar:r\"".into(),
            _ => "\"evil\"".into(),
        };
        let pred = if value.is_empty() {
            format!("{{ field: path, op: {} }}", op.id())
        } else {
            format!("{{ field: path, op: {}, value: {value} }}", op.id())
        };
        let yaml = MANIFEST.replace(
            "- { field: path, op: ends_with, value: \"\\\\evil.js\" }",
            &format!("- {pred}"),
        );
        let body = evaluate(&snap, &manifest(&yaml), &scope()).unwrap();
        let unimplemented: Vec<&String> = body
            .issues
            .iter()
            .filter(|i| i.contains("아직 없습니다") || i.contains("평가할 수 없습니다"))
            .collect();
        assert!(
            unimplemented.is_empty(),
            "'{}' 는 카탈로그가 {} 라고 하는데 평가되지 않았다: {unimplemented:?}",
            op.id(),
            op.info().implemented_in.as_str()
        );
    }
}

// ─────────────────────────────────────────── RPM 판 (코어 1.3.0)

/// RHEL 9 의 공지 한 줄 모양 — 공급사로 가르고, 판은 rpm 의 규칙으로 견준다.
const RPM_MANIFEST: &str = r#"
schema_version: 1
id: rpm-line
version: 0.1.0
min_core: "1.3.0"
platforms: [linux]
name: { ko: "예시", en: "Sample" }
scan_roots: ["/etc/php"]
subjects: [package]
detect:
  - id: rhel9
    subject: package
    where:
      all:
        - { field: vendor, op: equals, value: "Red Hat, Inc." }
        - { field: name, op: equals, value: php-cli }
        - { field: version, op: rpm_version_lt, value: "0:8.0.30-8.el9_8.1" }
verdict:
  require: "rhel9"
"#;

fn rpm(version: &str, vendor: &str) -> PackageRecord {
    PackageRecord {
        name: "php-cli".into(),
        version: version.into(),
        upstream_version: "8.0.30".into(),
        revision: String::new(),
        arch: "x86_64".into(),
        source: "php".into(),
        manager: "rpm".into(),
        vendor: vendor.into(),
    }
}

#[test]
fn an_rpm_line_picks_the_vendor_and_compares_as_rpm_does() {
    let mut sc = Scope::diagnostic(Vec::new(), Platform::Linux);
    sc.subjects.push(Subject::Package);
    let matched = |rec: PackageRecord| {
        let mut o = Observations::default();
        o.put(Subject::Package, &[rec]);
        let host = HostInfo {
            hostname: "H".into(),
            os: "linux".into(),
            version: "9".into(),
            arch: "amd64".into(),
        };
        let core = CoreInfo {
            version: "0".into(),
            build: "d".into(),
        };
        let env = remedy_artifacts::assemble(
            "r".into(),
            "2026-11-09T00:00:00Z".into(),
            host,
            core,
            &sc,
            o,
        );
        let body = evaluate(&Snapshot::from_envelope(&env), &manifest(RPM_MANIFEST), &sc).unwrap();
        assert!(body.issues.is_empty(), "{:?}", body.issues);
        body.verdicts.len()
    };
    const RH: &str = "Red Hat, Inc.";
    // 고친 판보다 낮다 — 개정의 `_` 뒤(`el9_8` 의 8 · `.1`)까지 rpm 의 규칙으로 본다.
    assert_eq!(matched(rpm("8.0.30-8.el9_7", RH)), 1);
    assert_eq!(matched(rpm("8.0.30-8.el9_8", RH)), 1);
    // 고친 판 · 그보다 높은 판.
    assert_eq!(matched(rpm("8.0.30-8.el9_8.1", RH)), 0);
    assert_eq!(matched(rpm("8.0.30-9.el9", RH)), 0);
    // 같은 판 문자열이라도 다른 공급사의 빌드는 그 공지의 대상이 아니다.
    assert_eq!(
        matched(rpm(
            "8.0.30-8.el9_7",
            "Rocky Enterprise Software Foundation"
        )),
        0
    );
}

// ─────────────────────────────────────────── apk 판 (코어 1.14.0)

/// Alpine 공지 한 줄 모양 — 상류 판으로 브랜치를 고르고, 판은 apk 의 규칙으로 견준다.
const APK_MANIFEST: &str = r#"
schema_version: 1
id: apk-line
version: 0.1.0
min_core: "1.14.0"
platforms: [linux]
name: { ko: "예시", en: "Sample" }
scan_roots: ["/etc/ssh"]
subjects: [package]
detect:
  - id: alpine324
    subject: package
    where:
      all:
        - { field: manager, op: equals, value: apk }
        - { field: name, op: equals, value: openssh-server }
        - { field: upstream_version, op: equals, value: "10.3" }
        - { field: version, op: apk_version_lt, value: "10.3_p1-r2" }
verdict:
  require: "alpine324"
"#;

fn apk(name: &str, version: &str, upstream: &str) -> PackageRecord {
    PackageRecord {
        name: name.into(),
        version: version.into(),
        upstream_version: upstream.into(),
        revision: String::new(),
        arch: "x86_64".into(),
        source: "openssh".into(),
        manager: "apk".into(),
        vendor: String::new(),
    }
}

fn apk_eval(recs: &[PackageRecord]) -> remedy_sdk::artifact::ScanBody {
    let mut sc = Scope::diagnostic(Vec::new(), Platform::Linux);
    sc.subjects.push(Subject::Package);
    let mut o = Observations::default();
    o.put(Subject::Package, recs);
    let host = HostInfo {
        hostname: "H".into(),
        os: "linux".into(),
        version: "3.24".into(),
        arch: "amd64".into(),
    };
    let core = CoreInfo {
        version: "0".into(),
        build: "d".into(),
    };
    let env = remedy_artifacts::assemble(
        "r".into(),
        "2026-11-13T00:00:00Z".into(),
        host,
        core,
        &sc,
        o,
    );
    evaluate(&Snapshot::from_envelope(&env), &manifest(APK_MANIFEST), &sc).unwrap()
}

#[test]
fn an_apk_line_tells_alpine_patch_releases_apart() {
    // 개정만 올려 고친 판 — 상류 판(`10.3`)이 같아 그 앞의 연산자로는 가릴 수 없었다.
    let body = apk_eval(&[apk("openssh-server", "10.3_p1-r1", "10.3")]);
    assert!(body.observation.is_complete(), "{:?}", body.issues);
    assert_eq!(body.verdicts.len(), 1);
    for fixed in ["10.3_p1-r2", "10.3_p1-r10", "10.3_p2-r0"] {
        let body = apk_eval(&[apk("openssh-server", fixed, "10.3")]);
        assert!(body.observation.is_complete(), "{fixed}: {:?}", body.issues);
        assert!(body.verdicts.is_empty(), "{fixed} 를 취약으로 읽었다");
    }
    // 이름이 다른 패키지의 낯선 판은 이 규칙이 재지 않는다 — 형제 술어가 이미 거짓이다. 그렇지
    // 않으면 그런 패키지가 하나라도 있는 Alpine 기계가 전부 *"재지 못했다"*(6)가 된다.
    let body = apk_eval(&[
        apk("busybox", "1.37.0~x-r0", "1.37.0"),
        apk("openssh-server", "10.3_p1-r2", "10.3"),
    ]);
    assert!(body.observation.is_complete(), "{:?}", body.issues);
    assert!(body.verdicts.is_empty());
    // 그 패키지의 판을 읽지 못하면 *"재지 못했다"* 다 — 안 맞았다로 접지 않는다.
    let body = apk_eval(&[apk("openssh-server", "10.3_P1-r1", "10.3")]);
    assert!(body.verdicts.is_empty());
    assert!(
        !body.observation.is_complete(),
        "읽지 못한 판을 조용히 지났다"
    );
    // 기계 쪽 값이면 그 값이 자리다(룰 쪽 값이면 `version: …` 꼴로 칸 이름이 붙는다).
    assert_eq!(
        body.observation.unreadable_versions,
        vec!["10.3_P1-r1".to_string()],
        "{:?}",
        body.issues
    );
    assert!(
        body.issues.iter().any(|i| i.contains("apk 가 적는 판")),
        "고칠 길을 말하지 않았다: {:?}",
        body.issues
    );
}

#[test]
fn a_single_star_does_not_cross_separators_but_a_double_one_does() {
    // 넘게 만들면 `C:\Users\*\Desktop` 이 훨씬 깊은 곳까지 지목하게 된다.
    // 넘어야 할 때 쓰는 것이 `**` 다.
    let a = format!("{ROOT}\\app-a");
    let env = snapshot(observations(
        vec![file(&format!("{a}\\evil.js"))],
        vec![task("A", &a)],
    ));
    let snap = Snapshot::from_envelope(&env);

    let verdicts = |pattern: &str| {
        let yaml = MANIFEST.replace(
            "op: ends_with, value: \"\\\\evil.js\"",
            &format!("op: glob, value: \"{pattern}\""),
        );
        evaluate(&snap, &manifest(&yaml), &scope())
            .unwrap()
            .verdicts
            .len()
    };

    assert_eq!(verdicts("**\\\\evil.js"), 1, "`**` 는 구분자를 넘어야 한다");
    assert_eq!(
        verdicts("*\\\\evil.js"),
        0,
        "`*` 가 구분자를 넘었다 — 룰이 의도한 것보다 넓은 것을 지목하게 된다"
    );
}

#[test]
fn a_yara_rule_without_content_is_unevaluated_not_a_miss() {
    // 미매치로 흘려보내면 룰이 죽은 채 "안 맞았다" 로 판정이 나간다 (설계-03 §1).
    let yaml = MANIFEST.replace(
        "- { field: path, op: ends_with, value: \"\\\\evil.js\" }",
        "- { yara: \"rules/x.yar:r\" }",
    );
    let a = format!("{ROOT}\\app-a");
    let env = snapshot(observations(
        vec![file(&format!("{a}\\evil.js"))],
        vec![task("A", &a)],
    ));
    let body = evaluate(&Snapshot::from_envelope(&env), &manifest(&yaml), &scope()).unwrap();
    assert!(
        body.issues
            .iter()
            .any(|i| i.contains("평가하지 못했습니다")),
        "훑을 본문이 없다는 사실이 보고되지 않았다: {:?}",
        body.issues
    );
    assert!(
        body.verdicts.is_empty(),
        "평가하지 못한 조건으로 판정하면 안 된다"
    );
    // **그리고 관측에 실려야 한다** (결정 2026-10-26). `issues` 에만 남으면 판정이
    // 없을 때 종료 코드가 0 "위협 없음" 이 되고, 무인 배포는 그 주의 줄이 실린
    // stderr 를 버린다 — 재지 못한 스캔이 깨끗하다고 말한다.
    assert_eq!(
        body.observation.unevaluated_rules,
        vec!["rules/x.yar:r".to_string()],
        "평가하지 못한 규칙이 관측에 실리지 않았다"
    );
    assert!(
        !body.observation.is_complete(),
        "평가하지 못했는데 관측이 완전하다고 한다"
    );
}

#[test]
fn a_yara_rule_unevaluated_on_many_records_is_named_once() {
    // 본문 없는 파일이 여럿이어도 **규칙은 한 번만** 적는다 — 이유 줄은 레코드가
    // 아니라 룰을 말한다. 레코드마다 적으면 큰 폴더 하나가 화면을 덮는다.
    let yaml = MANIFEST.replace(
        "- { field: path, op: ends_with, value: \"\\\\evil.js\" }",
        "- { yara: \"rules/x.yar:r\" }",
    );
    let a = format!("{ROOT}\\app-a");
    let env = snapshot(observations(
        vec![
            file(&format!("{a}\\evil.js")),
            file(&format!("{a}\\other.js")),
            file(&format!("{a}\\third.js")),
        ],
        vec![task("A", &a)],
    ));
    let body = evaluate(&Snapshot::from_envelope(&env), &manifest(&yaml), &scope()).unwrap();
    assert_eq!(
        body.observation.unevaluated_rules,
        vec!["rules/x.yar:r".to_string()],
        "같은 규칙이 여러 번 실렸거나 실리지 않았다"
    );
}

#[test]
fn a_rule_that_never_touches_yara_leaves_the_observation_complete() {
    // **역검증.** 새 필드가 YARA 와 무관한 평가까지 불완전하게 만들면, 모든
    // 스캔이 6 을 내고 운영자는 6 을 정상으로 배운다 — 그러면 6 이 죽는다.
    let a = format!("{ROOT}\\app-a");
    let env = snapshot(observations(
        vec![file(&format!("{a}\\evil.js"))],
        vec![task("A", &a)],
    ));
    let body = evaluate(
        &Snapshot::from_envelope(&env),
        &manifest(MANIFEST),
        &scope(),
    )
    .unwrap();
    assert!(
        body.observation.unevaluated_rules.is_empty(),
        "YARA 를 쓰지 않았는데 미평가가 실렸다: {:?}",
        body.observation.unevaluated_rules
    );
}

#[test]
fn exclude_suppresses_a_match() {
    let yaml = MANIFEST.replace(
        "    capture:\n      script_path:",
        "    exclude:\n      - { field: source, op: contains, value: \"\\\\tasks\\\\microsoft\\\\windows\\\\a\" }\n    capture:\n      script_path:",
    );
    let a = format!("{ROOT}\\app-a");
    let env = snapshot(observations(
        vec![file(&format!("{a}\\evil.js"))],
        vec![task("A", &a)],
    ));
    let body = evaluate(&Snapshot::from_envelope(&env), &manifest(&yaml), &scope()).unwrap();
    assert!(
        body.verdicts.is_empty(),
        "제외 조건에 걸린 작업은 매치가 아니다"
    );
}

#[test]
fn a_field_the_core_never_fills_is_reported_in_the_scan_itself() {
    // **린트는 건너뛸 수 있고, 실행하는 사람은 매니페스트를 읽지 않는다.**
    // 산출물이 홀로 읽혀야 한다는 요구(설계-03 §1)를 지키려면 `scan.json` 이
    // 그 사실을 들고 있어야 한다 (설계-09 P9).
    //
    // **필드를 `signature.subject` 에서 `streams` 로 바꿨다** (2026-09-05).
    // `signature` 는 Windows 에서 채워지게 됐고, 이 스냅샷은 Windows 다 —
    // 그대로 두면 이 시험이 "채우지 않는 필드" 가 아니라 **채우는 필드**를
    // 대고 묻게 된다. `streams` 는 열거에 unsafe 가 필요해 어느 플랫폼에서도
    // 비어 있다.
    let y = r#"
schema_version: 1
id: unfilled
version: 1.0.0
min_core: '1.0.0'
platforms: [windows]
name: { en: 'unfilled' }
scan_roots: ['c:\users\t\appdata\local\programs']
subjects: [file]
detect:
  - id: signed
    subject: file
    where: [{ field: 'streams', op: exists }]
verdict: { require: 'signed' }
"#;
    let env = snapshot(observations(
        vec![file(&format!(r"{ROOT}\app-a\evil.js"))],
        vec![],
    ));
    let body = evaluate(&Snapshot::from_envelope(&env), &manifest(y), &scope()).unwrap();

    // 레코드가 있는데도 아무것도 안 잡힌다 — 그것이 조용하면 안 되는 이유다.
    assert!(body.evidence.is_empty());
    assert_eq!(
        body.issues.len(),
        1,
        "규칙마다 한 번이어야 한다(레코드마다가 아니라): {:?}",
        body.issues
    );
    assert!(body.issues[0].contains("signed"), "{:?}", body.issues);
    assert!(
        body.issues[0].contains("streams") && body.issues[0].contains("채우지 않습니다"),
        "{:?}",
        body.issues
    );
    // **어디서나 비는 필드에는 플랫폼을 붙이지 않는다.** 붙이면 다른 플랫폼에서는
    // 산다고 읽힌다 (2026-09-05, `file.signature` 가 그 반대 모양이었다).
    assert!(
        !body.issues[0].contains("windows 에서") && !body.issues[0].contains("linux 에서"),
        "어디서나 비는 필드인데 플랫폼을 붙였다: {:?}",
        body.issues
    );
}

/// **Windows 도 `process.modules` 를 채운다 — 그래서 *"채우지 않습니다"* 진단이 나오면 안 된다**
/// (2026-11-12 · `remedy-winmods`).
///
/// 2026-10-27 부터 이 자리는 *"빈 목록은 두 방향으로 틀리고 진단 한 줄이 둘을 다 덮는다"* 를 쟀다 —
/// Windows 수집기가 목록을 늘 비웠고, 그 축을 `NOT_POPULATED_YET` 이 들고 있었다. 이제 그 줄을
/// 뺐으므로 Windows 스냅샷에서 모듈을 쓴 룰에 그 진단이 붙으면 **채워진 목록을 쓴 룰에 거짓
/// 경고**가 된다. 빈 목록의 평가 자체는 그대로다 — 평가기가 목록을 JSON 문자열로 꺼내므로
/// (`expr::field`) `exists` 는 `"[]"` 에서도 참이고 `contains` 는 거짓이다(보호 프로세스 · 끝난
/// 프로세스의 빈 목록이 그 꼴이다).
#[test]
fn a_windows_module_list_is_no_longer_flagged_as_unpopulated() {
    let mut obs = Observations::default();
    obs.put(
        Subject::Process,
        &[proc_without_modules(4), proc_without_modules(8)],
    );
    // **`Scope::diagnostic` 은 `file`·`persistence` 둘만 담는다.** 그대로 쓰면
    // 프로세스가 스냅샷에 들어오지 않아 이 시험이 아무것도 재지 않는다 —
    // 처음에 그렇게 썼고 `exists` 가 0건으로 나왔다.
    let mut sc = scope();
    sc.subjects.push(Subject::Process);
    let env = remedy_artifacts::assemble(
        "r".into(),
        "2026-08-20T00:00:00Z".into(),
        HostInfo {
            hostname: "H".into(),
            os: "windows".into(),
            version: "10".into(),
            arch: "amd64".into(),
        },
        CoreInfo {
            version: "0".into(),
            build: "d".into(),
        },
        &sc,
        obs,
    );
    let snap = Snapshot::from_envelope(&env);
    let scope = || sc.clone();

    // ── `exists` — 빈 목록 `"[]"` 도 있는 값이다 ───────────────────────
    let seen = evaluate(&snap, &manifest(&modules_rule("exists", None)), &scope()).unwrap();
    assert_eq!(
        seen.evidence.len(),
        2,
        "빈 목록인데도 둘 다 걸려야 한다 — `[]` 는 있는 값이다: {:?}",
        seen.evidence
    );
    assert!(
        !seen
            .issues
            .iter()
            .any(|i| i.contains("modules") && i.contains("채우지 않습니다")),
        "Windows 도 채우는데 '채우지 않습니다' 가 붙었다: {:?}",
        seen.issues
    );

    // ── `contains` — 빈 목록에서는 거짓이다 ──────────────────────────
    let none = evaluate(
        &snap,
        &manifest(&modules_rule("contains", Some("ntdll"))),
        &scope(),
    )
    .unwrap();
    assert!(
        none.evidence.is_empty(),
        "빈 목록에서 contains 가 걸렸다: {:?}",
        none.evidence
    );
    assert!(
        !none.issues.iter().any(|i| i.contains("modules")),
        "Windows 도 채우는데 모듈 진단이 붙었다: {:?}",
        none.issues
    );
}

/// 모듈 목록이 빈 Windows 프로세스 — 보호 프로세스(PPL)와 끝난 프로세스가 그렇다(`remedy-winmods`).
fn proc_without_modules(pid: u32) -> remedy_artifacts::ProcessRecord {
    remedy_artifacts::ProcessRecord {
        pid,
        ppid: 1,
        image_path: format!(r"{ROOT}\svc-{pid}.exe"),
        cmdline: String::new(),
        cmdline_decoded: String::new(),
        args: String::new(),
        user: "t".into(),
        start_time: "2026-08-20T00:00:00Z".into(),
        modules: Vec::new(),
        modules_denied: false,
    }
}

fn modules_rule(op: &str, value: Option<&str>) -> String {
    let v = match value {
        Some(v) => format!(", value: {v}"),
        None => String::new(),
    };
    format!(
        r#"
schema_version: 1
id: mods
version: 1.0.0
min_core: '1.0.0'
platforms: [windows]
name: {{ en: 'mods' }}
scan_roots: ['{ROOT}']
subjects: [process]
detect:
  - id: mods
    subject: process
    where: [{{ field: modules, op: {op}{v} }}]
verdict: {{ require: 'mods' }}
"#
    )
}

/// **한 플랫폼에서만 비는 필드는 그 플랫폼의 스냅샷에서만 말한다.**
///
/// `file.signature` 는 Windows 에서 `remedy-wintrust` 가 채우고 Linux 에는
/// Authenticode 가 없어 비어 있다. 2026-09-05 까지 축이 없어 어디서나 죽었다고
/// 말했고, 그것은 Windows 작성자에게 거짓말이었다.
#[test]
fn a_field_empty_on_one_platform_is_reported_only_there() {
    let y = r#"
schema_version: 1
id: sig
version: 1.0.0
min_core: '1.0.0'
platforms: [windows, linux]
name: { en: 'sig' }
scan_roots: ['c:\users\t\appdata\local\programs']
subjects: [file]
detect:
  - id: signed
    subject: file
    where: [{ field: 'signature.subject', op: equals, value: 'Acme' }]
verdict: { require: 'signed' }
"#;
    let env = snapshot(observations(
        vec![file(&format!(r"{ROOT}\app-a\evil.js"))],
        vec![],
    ));
    let snap = Snapshot::from_envelope(&env);

    // Windows 스냅샷 — 채워지므로 말할 것이 없다.
    let win = evaluate(&snap, &manifest(y), &scope()).unwrap();
    assert!(
        win.issues.is_empty(),
        "Windows 에서 채워지는 필드를 죽었다고 한다: {:?}",
        win.issues
    );

    // Linux 스냅샷 — 정말 비므로 말한다. 그리고 **어느 플랫폼인지** 말한다.
    let mut lin_scope = scope();
    lin_scope.platform = Platform::Linux;
    let lin = evaluate(&snap, &manifest(y), &lin_scope).unwrap();
    assert_eq!(lin.issues.len(), 1, "{:?}", lin.issues);
    assert!(
        lin.issues[0].contains("linux 에서"),
        "어느 플랫폼인지 말하지 않는다: {:?}",
        lin.issues
    );
}

#[test]
fn a_rule_on_filled_fields_leaves_the_scan_quiet() {
    // 위 시험이 "언제나 한 줄 남긴다" 로 통과하면 안 된다.
    let env = snapshot(observations(
        vec![file(&format!(r"{ROOT}\app-a\evil.js"))],
        vec![task("t", &format!(r"{ROOT}\app-a"))],
    ));
    let body = evaluate(
        &Snapshot::from_envelope(&env),
        &manifest(MANIFEST),
        &scope(),
    )
    .unwrap();
    assert!(
        !body.issues.iter().any(|i| i.contains("채우지 않습니다")),
        "{:?}",
        body.issues
    );
}

// ── 정규식은 패턴마다 한 번 컴파일한다 (2026-09-28) ─────────────────────
//
// `matches` 는 레코드마다 불린다. 컴파일한 정규식을 다시 쓰게 되면서 아래 셋이
// 달라지면 안 된다 — 패턴이 다른 규칙끼리 섞이지 않는가 · 보간된 값마다 따로
// 서는가 · 잘못된 정규식의 보고가 전과 같은가.

const REGEXES: &str = r#"
schema_version: 1
id: regexes
version: 0.1.0
min_core: "1.0.0"
platforms: [windows]
name: { en: "regexes" }
scan_roots: ["c:\\users\\t\\appdata\\local\\programs"]
subjects: [file]
detect:
  - id: js
    subject: file
    where: [{ field: path, op: matches, value: "(?i)evil\\.js$" }]
  - id: dll
    subject: file
    where: [{ field: path, op: matches, value: "(?i)bad\\.dll$" }]
verdict:
  require: "js and dll"
"#;

fn paths_of(body: &remedy_sdk::artifact::ScanBody, rule: &str) -> Vec<String> {
    body.evidence
        .iter()
        .filter(|e| e.rule == rule)
        .filter_map(|e| e.target["path"].as_str().map(str::to_string))
        .collect()
}

#[test]
fn two_patterns_on_the_same_records_stay_apart() {
    let a = format!("{ROOT}\\app-a");
    let env = snapshot(observations(
        vec![
            file(&format!("{a}\\evil.js")),
            file(&format!("{a}\\bad.dll")),
            file(&format!("{a}\\notes.txt")),
        ],
        vec![],
    ));
    let body = evaluate(&Snapshot::from_envelope(&env), &manifest(REGEXES), &scope()).unwrap();
    assert_eq!(body.verdicts.len(), 1, "{:?}", body.issues);
    assert_eq!(paths_of(&body, "js"), vec![format!("{a}\\evil.js")]);
    assert_eq!(paths_of(&body, "dll"), vec![format!("{a}\\bad.dll")]);
}

/// 보간된 패턴 — 그룹마다 값이 다르다. 캐시가 보간 **전** 문자열로 열리면
/// 둘째 그룹이 첫째 그룹의 정규식을 받아 쓴다.
const PER_GROUP: &str = r#"
schema_version: 1
id: per-group
version: 0.1.0
min_core: "1.0.0"
platforms: [windows]
name: { en: "per group" }
scan_roots: ["c:\\users\\t\\appdata\\local\\programs"]
subjects: [persistence, file]
detect:
  - id: task
    subject: persistence
    where:
      - { field: args, op: matches, value: "(?i)\\.js(\\s|$)" }
    capture:
      script_path: "args | first_path"
      payload_dir: "${script_path} | dirname"
      nm: "name"
  - id: payload
    subject: file
    from: "${task.payload_dir}"
    where:
      - { field: path, op: matches, value: "(?i)${task.nm}\\.js$" }
verdict:
  require: "task and payload"
"#;

#[test]
fn an_interpolated_pattern_stands_per_group() {
    let a = format!("{ROOT}\\app-a");
    let b = format!("{ROOT}\\app-b");
    let env = snapshot(observations(
        vec![
            file(&format!("{a}\\alpha.js")),
            file(&format!("{a}\\beta.js")),
            file(&format!("{b}\\alpha.js")),
            file(&format!("{b}\\beta.js")),
        ],
        vec![task("alpha", &a), task("beta", &b)],
    ));
    let body = evaluate(
        &Snapshot::from_envelope(&env),
        &manifest(PER_GROUP),
        &scope(),
    )
    .unwrap();
    assert_eq!(body.verdicts.len(), 2, "{:?}", body.issues);
    for (nm, dir) in [("alpha", &a), ("beta", &b)] {
        let g = body
            .groups
            .iter()
            .find(|g| g.captures.get("task.nm").map(String::as_str) == Some(nm))
            .unwrap_or_else(|| panic!("{nm} 그룹이 없다"));
        let payload: Vec<&str> = g
            .evidence
            .iter()
            .filter_map(|id| body.evidence.iter().find(|x| &x.id == id))
            .filter(|e| e.rule == "payload")
            .filter_map(|e| e.target["path"].as_str())
            .collect();
        assert_eq!(
            payload,
            vec![format!("{dir}\\{nm}.js").as_str()],
            "{nm} 그룹"
        );
    }
}

#[test]
fn a_bad_pattern_is_still_reported_once() {
    // 캐시가 컴파일 오류까지 담아도 보고는 전과 같아야 한다. 평가는 레코드마다
    // 한 줄씩 남기고 `evaluate` 가 끝에서 정렬·중복 제거하므로 **한 줄**이다 —
    // 캐시를 넣기 전에 이 시험으로 잰 값이다.
    let yaml = REGEXES.replace(r#""(?i)bad\\.dll$""#, r#""(unclosed""#);
    let a = format!("{ROOT}\\app-a");
    let env = snapshot(observations(
        vec![
            file(&format!("{a}\\evil.js")),
            file(&format!("{a}\\bad.dll")),
            file(&format!("{a}\\notes.txt")),
        ],
        vec![],
    ));
    let body = evaluate(&Snapshot::from_envelope(&env), &manifest(&yaml), &scope()).unwrap();
    let bad: Vec<&String> = body
        .issues
        .iter()
        .filter(|i| i.starts_with("정규식 '(unclosed' 가 올바르지 않습니다:"))
        .collect();
    assert_eq!(bad.len(), 1, "{:?}", body.issues);
    assert!(body.verdicts.is_empty(), "잘못된 정규식은 매치가 아니다");
}

// ─────────────────────────────────────────── 아카이브 안의 항목 (`archive_entry` · 코어 1.11.0)

const ARCHIVE_MANIFEST: &str = r#"
schema_version: 1
id: arch
version: 0.1.0
min_core: "1.0.0"
platforms: [windows]
kind: check
name: { ko: "a", en: "a" }
scan_roots: ["c:\\users\\t\\appdata\\local\\programs"]
subjects: [file, archive_entry]
archive_members: ["pom.properties"]
detect:
  - id: war
    subject: file
    where:
      - { field: path, op: ends_with, value: "\\app\\app.war" }
    capture:
      dir: "path | dirname"
  - id: pom
    subject: archive_entry
    from: "${war.dir}"
    where:
      - { field: name, op: equals, value: "pom.properties" }
      - { field: text, op: matches, value: "(?m)^version=2\\.14\\.1$" }
verdict:
  require: "war and pom"
"#;

/// `from` 은 아카이브의 **디스크 자리**(`archive`)로 좁힌다 — 그 `path` 는 안쪽 경로라 디스크 폴더와 견주면 늘
/// 거짓이다. 부모가 찍은 앱 폴더 안의 war 만 본다.
#[test]
fn from_narrows_archive_entries_by_the_archive_on_disk() {
    use remedy_artifacts::ArchiveEntryRecord;
    let pom = |archive: &str| ArchiveEntryRecord {
        archive: archive.into(),
        path:
            "WEB-INF/lib/a.jar!/META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties"
                .into(),
        name: "pom.properties".into(),
        depth: 2,
        size: 40,
        sha256: None,
        text: Some("artifactId=log4j-core\nversion=2.14.1\n".into()),
        error: None,
    };
    let app = format!("{ROOT}\\app\\app.war");
    let other = format!("{ROOT}\\other\\x.war");
    let mut obs = Observations::default();
    obs.put(Subject::File, &[file(&app), file(&other)]);
    obs.put(Subject::ArchiveEntry, &[pom(&app), pom(&other)]);
    let mut sc = scope();
    sc.subjects = vec![Subject::File, Subject::ArchiveEntry];
    let env = remedy_artifacts::assemble(
        "r".into(),
        "2026-11-12T00:00:00Z".into(),
        HostInfo {
            hostname: "H".into(),
            os: "windows".into(),
            version: "10".into(),
            arch: "amd64".into(),
        },
        CoreInfo {
            version: "0".into(),
            build: "d".into(),
        },
        &sc,
        obs,
    );
    let body = evaluate(
        &Snapshot::from_envelope(&env),
        &manifest(ARCHIVE_MANIFEST),
        &sc,
    )
    .unwrap();
    let hits: Vec<&str> = body
        .evidence
        .iter()
        .filter(|e| e.rule == "pom")
        .filter_map(|e| e.target.get("archive").and_then(|v| v.as_str()))
        .collect();
    assert_eq!(hits, [app.as_str()], "{:?}", body.evidence);
    assert_eq!(body.verdicts.len(), 1, "{:?}", body.issues);
}

// ─────────────────────────────────────────── 지금 도는 커널 (`kernel` · 코어 1.28.0)

/// 깔린 커널 전부가 아니라 **지금 도는 커널의 패키지**를 고르는 꼴 — `kernel` 에서 capture 한 값을 `package`
/// 의 이름 · 판에 보간한다. rpm 판은 `[epoch:]판-개정` 이라(`package.rs`) epoch 이 붙은 꼴을 `ends_with ':…'` 로
/// 받는다. `in` 목록 안의 `${}` 는 참조로 세지 않으므로 any 안의 equals 로 적는다.
///
/// 이어지지 않으면 확인 필요다 — 0 은 이어진 패키지 위에서만 난다.
const KERNEL_MANIFEST: &str = r#"
schema_version: 1
id: running-kernel
version: 0.1.0
min_core: "1.28.0"
platforms: [linux]
kind: check
name: { ko: "예시", en: "Sample" }
scan_roots: ["/var/lib/dpkg/status"]
subjects: [package, kernel]
detect:
  - id: run
    subject: kernel
    where:
      - { field: release, op: exists }
    capture: { r: "release", n: "release_noarch" }
  - id: linked
    subject: package
    where:
      any:
        - { field: name, op: equals, value: "linux-image-${run.r}" }
        - { field: version, op: equals, value: "${run.n}" }
        - { field: version, op: ends_with, value: ":${run.n}" }
verdict:
  require: "linked"
  unconfirmed:
    - when: "not linked"
      why: { ko: "지금 도는 커널의 패키지를 찾지 못했습니다", en: "the running kernel's package was not found" }
"#;

const OSRELEASE: &str = "/proc/sys/kernel/osrelease";

fn running(release: &str, noarch: &str) -> remedy_artifacts::KernelRecord {
    remedy_artifacts::KernelRecord {
        release: release.into(),
        build: "#1 SMP PREEMPT_DYNAMIC Debian 6.1.187-1 (2026-09-07)".into(),
        release_noarch: noarch.into(),
        signature: String::new(),
    }
}

fn kpkg(name: &str, version: &str, manager: &str) -> PackageRecord {
    PackageRecord {
        name: name.into(),
        version: version.into(),
        upstream_version: String::new(),
        revision: String::new(),
        arch: "amd64".into(),
        source: String::new(),
        manager: manager.into(),
        vendor: String::new(),
    }
}

/// 수집기의 `harvest!` 와 같은 차례로 담는다 — 거부 · 잘림을 합치고, 빈 목록도 담는다.
fn kernel_eval(
    kernel: remedy_artifacts::Harvest<remedy_artifacts::KernelRecord>,
    pkgs: &[PackageRecord],
) -> remedy_sdk::artifact::ScanBody {
    let mut sc = Scope::diagnostic(Vec::new(), Platform::Linux);
    sc.subjects = vec![Subject::Package, Subject::Kernel];
    let mut o = Observations::default();
    o.put(Subject::Package, pkgs);
    o.absorb(&kernel);
    o.put(Subject::Kernel, &kernel.records);
    let host = HostInfo {
        hostname: "H".into(),
        os: "linux".into(),
        version: String::new(),
        arch: "amd64".into(),
    };
    let core = CoreInfo {
        version: "0".into(),
        build: "d".into(),
    };
    let env = remedy_artifacts::assemble(
        "r".into(),
        "2026-11-28T00:00:00Z".into(),
        host,
        core,
        &sc,
        o,
    );
    let mut body = evaluate(
        &Snapshot::from_envelope(&env),
        &manifest(KERNEL_MANIFEST),
        &sc,
    )
    .unwrap();
    assert!(body.issues.is_empty(), "{:?}", body.issues);
    // 파이프라인이 하는 대로(`remedy-core` 의 `pipeline.rs`) 스냅샷이 아는 관측(거부 · 잘림)에 평가가 아는 것을
    // 얹는다 — 종료 코드는 이 합친 관측으로 정해진다.
    body.observation = remedy_sdk::artifact::Observation {
        unevaluated_rules: std::mem::take(&mut body.observation.unevaluated_rules),
        unreadable_versions: std::mem::take(&mut body.observation.unreadable_versions),
        unconfirmed: std::mem::take(&mut body.observation.unconfirmed),
        ..env.body.observation()
    };
    body
}

fn one(
    r: remedy_artifacts::KernelRecord,
) -> remedy_artifacts::Harvest<remedy_artifacts::KernelRecord> {
    remedy_artifacts::Harvest {
        records: vec![r],
        ..Default::default()
    }
}

/// `linked` 가 고른 패키지 이름 · 판.
fn linked(body: &remedy_sdk::artifact::ScanBody) -> Vec<String> {
    body.evidence
        .iter()
        .filter(|e| e.rule == "linked")
        .map(|e| {
            format!(
                "{} {}",
                e.target["name"].as_str().unwrap_or(""),
                e.target["version"].as_str().unwrap_or("")
            )
        })
        .collect()
}

/// dpkg 는 **이름**으로 잇는다 — 커널 두 판이 함께 깔려 있어도 지금 도는 쪽 하나만 고른다.
#[test]
fn the_running_kernel_picks_its_own_dpkg_package_by_name() {
    let pkgs = [
        kpkg("linux-image-6.1.0-50-amd64", "6.1.176-1", "dpkg"),
        kpkg("linux-image-6.1.0-53-amd64", "6.1.187-1", "dpkg"),
        kpkg("linux-image-amd64", "6.1.187-1", "dpkg"),
    ];
    for (release, want) in [
        ("6.1.0-53-amd64", "linux-image-6.1.0-53-amd64 6.1.187-1"),
        ("6.1.0-50-amd64", "linux-image-6.1.0-50-amd64 6.1.176-1"),
    ] {
        let body = kernel_eval(one(running(release, release)), &pkgs);
        assert_eq!(linked(&body), [want], "{release}");
        assert_eq!(body.verdicts.len(), 1, "{release}");
        assert!(body.observation.unconfirmed.is_empty(), "{release}");
    }
}

/// rpm 은 **판**으로 잇는다 — `release_noarch` 가 `판-개정` 과 같고, epoch 이 붙으면 `:` 뒤가 같다. 앞이 더 긴
/// 판(`15.10…`)은 `:` 경계 때문에 잇지 않는다.
#[test]
fn an_rpm_kernel_links_by_version_with_or_without_epoch() {
    let pkgs = [
        kpkg("kernel-core", "5.14.0-427.13.1.el9_4", "rpm"),
        kpkg("kernel-core", "5.14.0-503.23.1.el9_5", "rpm"),
        kpkg("kernel", "1:5.10.228-219.884.amzn2", "rpm"),
        kpkg("kernel", "2:15.10.228-219.884.amzn2", "rpm"),
    ];
    let body = kernel_eval(
        one(running(
            "5.14.0-503.23.1.el9_5.x86_64",
            "5.14.0-503.23.1.el9_5",
        )),
        &pkgs,
    );
    assert_eq!(linked(&body), ["kernel-core 5.14.0-503.23.1.el9_5"]);
    let body = kernel_eval(
        one(running(
            "5.10.228-219.884.amzn2.x86_64",
            "5.10.228-219.884.amzn2",
        )),
        &pkgs,
    );
    assert_eq!(linked(&body), ["kernel 1:5.10.228-219.884.amzn2"]);
}

/// 이어지는 패키지가 없으면 판정이 서지 않고 룰의 확인 필요가 선다(6) — 컨테이너 · 직접 지은 커널의 꼴이다.
#[test]
fn a_running_kernel_without_its_package_is_unconfirmed() {
    let pkgs = [kpkg("linux-image-6.1.0-53-amd64", "6.1.187-1", "dpkg")];
    let body = kernel_eval(
        one(running(
            "5.15.167.4-microsoft-standard-WSL2",
            "5.15.167.4-microsoft-standard-WSL2",
        )),
        &pkgs,
    );
    assert!(linked(&body).is_empty());
    assert!(body.verdicts.is_empty());
    assert_eq!(body.observation.unconfirmed.len(), 1);
    assert!(
        !body.observation.is_complete_for_check(),
        "확인 필요인데 0 으로 끝난다"
    );
}

/// `kernel` 이 0건이면 그 값을 보간하는 자식은 **평가하지 않는다** — 빈 값으로 펴서 `linux-image-` 와 맞추지 않는다.
#[test]
fn with_no_kernel_record_the_linked_rule_is_not_evaluated() {
    let pkgs = [kpkg("linux-image-", "", "dpkg"), kpkg("x", ":", "rpm")];
    let body = kernel_eval(remedy_artifacts::Harvest::default(), &pkgs);
    assert!(
        linked(&body).is_empty(),
        "빈 보간으로 패키지를 이었다: {:?}",
        body.evidence
    );
    assert!(body.verdicts.is_empty());
    assert_eq!(body.observation.unconfirmed.len(), 1);
}

/// `osrelease` 를 못 읽은 수집(0건 + 거부)은 **확인 필요 줄이 없어도** 6 이다 — 리눅스의 거부는 점검도 건너뛰지
/// 않는다(`check_skips_denied`). 문이 닫힌 룰도 그 기계에서 0 을 내지 않는다.
#[test]
fn a_denied_kernel_read_is_incomplete_even_without_the_rules_unconfirmed_line() {
    let mut h = remedy_artifacts::Harvest::<remedy_artifacts::KernelRecord>::default();
    h.deny(OSRELEASE);
    let body = kernel_eval(h, &[]);
    assert!(body.verdicts.is_empty());
    assert_eq!(body.observation.denied_dirs, 1);
    assert_eq!(body.observation.denied_paths, [OSRELEASE]);
    let without_rule = remedy_sdk::artifact::Observation {
        unconfirmed: Vec::new(),
        ..body.observation.clone()
    };
    assert!(
        !without_rule.is_complete_for_check(),
        "못 읽은 커널 위에서 '없다' 를 말한다"
    );
}

/// 내용 없이 남은 폴더를 근거로 판정한다(이슈 #204 · `dir`). 경로 끝의 폴더 이름으로 짚는다.
const DIR_MANIFEST: &str = r#"
schema_version: 1
id: leftover-dir
version: 0.1.0
min_core: "1.30.0"
platforms: [linux]
kind: check
name: { ko: "예시", en: "Sample" }
scan_roots: ["/opt"]
subjects: [dir]
detect:
  - id: leftover
    subject: dir
    where:
      - { field: path, op: ends_with, value: "/leftover" }
verdict:
  require: "leftover"
"#;

fn dir_eval(paths: &[&str]) -> remedy_sdk::artifact::ScanBody {
    let mut sc = Scope::diagnostic(vec!["/opt".into()], Platform::Linux);
    sc.subjects = vec![Subject::Dir];
    let records: Vec<remedy_artifacts::DirRecord> = paths
        .iter()
        .map(|p| remedy_artifacts::DirRecord {
            path: (*p).to_string(),
        })
        .collect();
    let mut o = Observations::default();
    o.put(Subject::Dir, &records);
    let env = remedy_artifacts::assemble(
        "r".into(),
        "2026-12-02T00:00:00Z".into(),
        HostInfo {
            hostname: "H".into(),
            os: "linux".into(),
            version: String::new(),
            arch: "amd64".into(),
        },
        CoreInfo {
            version: "0".into(),
            build: "d".into(),
        },
        &sc,
        o,
    );
    let body = evaluate(&Snapshot::from_envelope(&env), &manifest(DIR_MANIFEST), &sc).unwrap();
    assert!(body.issues.is_empty(), "{:?}", body.issues);
    body
}

#[test]
fn a_leftover_folder_is_evidence_when_the_rule_declares_dir() {
    let body = dir_eval(&["/opt/app", "/opt/leftover"]);
    assert_eq!(body.verdicts.len(), 1);
    let hit: Vec<&str> = body
        .evidence
        .iter()
        .filter(|e| e.rule == "leftover")
        .map(|e| e.target["path"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(hit, ["/opt/leftover"]);
    // 그 폴더가 없으면 판정이 서지 않는다.
    assert!(dir_eval(&["/opt/app"]).verdicts.is_empty());
}

// ─────────────────────────────────────────── 이 기계의 펌웨어 (`firmware` · 코어 1.31.0)

/// 제조사의 **보드마다** 고친 판 표와 견주는 꼴 — 이슈 #212 3차 룰의 뼈대. 판은 `pkg_version_lt` 로 견준다 — dpkg 의
/// 순서가 Supermicro 의 글자 꼬리 꼴과 같다(`3.1 < 3.1a < 3.2` · debian:12 `dpkg --compare-versions` 실측 2026-12-03).
/// 표에 없는 펌웨어와 펌웨어를 읽지 못한 기계는 확인 필요다 — 0 은 표에 든 보드의 고친 판에서만 난다.
const FIRMWARE_MANIFEST: &str = r#"
schema_version: 1
id: firmware-table
version: 0.1.0
min_core: "1.31.0"
platforms: [linux]
kind: check
name: { ko: "예시", en: "Sample" }
scan_roots: ["/var/lib/dpkg/status"]
subjects: [firmware]
detect:
  - id: fw
    subject: firmware
    where:
      - { field: vendor, op: exists }
  - id: listed
    subject: firmware
    where:
      - { field: board_vendor, op: equals, value: "Supermicro" }
      - { field: board_name, op: in, value: ["X13DEi-T", "X13DEG-QT"] }
  - id: vulnerable
    subject: firmware
    where:
      - { field: board_vendor, op: equals, value: "Supermicro" }
      - { field: board_name, op: in, value: ["X13DEi-T", "X13DEG-QT"] }
      - { field: version, op: pkg_version_lt, value: "3.2" }
verdict:
  require: "vulnerable"
  unconfirmed:
    - when: "not fw"
      why: { ko: "펌웨어를 읽지 못했습니다", en: "firmware not read" }
    - when: "fw and not listed"
      why: { ko: "고친 판 표가 없는 펌웨어입니다", en: "no fixed-version table for this firmware" }
"#;

fn board(name: &str, version: &str) -> remedy_artifacts::FirmwareRecord {
    remedy_artifacts::FirmwareRecord {
        vendor: "American Megatrends International, LLC.".into(),
        version: version.into(),
        date: "05/14/2026".into(),
        board_vendor: "Supermicro".into(),
        board_name: name.into(),
        system_vendor: "Supermicro".into(),
        product_name: "SYS-221H-TNR".into(),
        boot_mode: "uefi".into(),
        network_boot: "yes".into(),
    }
}

/// 수집기의 `harvest!` 와 같은 차례로 담고, 파이프라인처럼 스냅샷의 관측에 평가가 아는 것을 얹는다(`kernel_eval` 과 같다).
fn firmware_eval(
    fw: remedy_artifacts::Harvest<remedy_artifacts::FirmwareRecord>,
) -> remedy_sdk::artifact::ScanBody {
    let mut sc = Scope::diagnostic(Vec::new(), Platform::Linux);
    sc.subjects = vec![Subject::Firmware];
    let mut o = Observations::default();
    o.absorb(&fw);
    o.put(Subject::Firmware, &fw.records);
    let env = remedy_artifacts::assemble(
        "r".into(),
        "2026-12-03T00:00:00Z".into(),
        HostInfo {
            hostname: "H".into(),
            os: "linux".into(),
            version: String::new(),
            arch: "amd64".into(),
        },
        CoreInfo {
            version: "0".into(),
            build: "d".into(),
        },
        &sc,
        o,
    );
    let mut body = evaluate(
        &Snapshot::from_envelope(&env),
        &manifest(FIRMWARE_MANIFEST),
        &sc,
    )
    .unwrap();
    body.observation = remedy_sdk::artifact::Observation {
        unevaluated_rules: std::mem::take(&mut body.observation.unevaluated_rules),
        unreadable_versions: std::mem::take(&mut body.observation.unreadable_versions),
        unconfirmed: std::mem::take(&mut body.observation.unconfirmed),
        ..env.body.observation()
    };
    body
}

fn fw_one(
    r: remedy_artifacts::FirmwareRecord,
) -> remedy_artifacts::Harvest<remedy_artifacts::FirmwareRecord> {
    remedy_artifacts::Harvest {
        records: vec![r],
        ..Default::default()
    }
}

/// 표에 든 보드는 고친 판과 견준다 — 글자 꼬리 판(`3.1a` · `3.2a`)도 dpkg 순서로 선다.
#[test]
fn a_listed_board_is_compared_with_its_fixed_version_letters_included() {
    for (version, vulnerable) in [
        ("3.1", true),
        ("3.1a", true),
        ("2.9b", true),
        ("3.2", false),
        ("3.2a", false),
        ("3.10", false),
    ] {
        let body = firmware_eval(fw_one(board("X13DEi-T", version)));
        assert!(body.issues.is_empty(), "{version}: {:?}", body.issues);
        assert_eq!(!body.verdicts.is_empty(), vulnerable, "{version}");
        assert!(body.observation.unconfirmed.is_empty(), "{version}");
        if !vulnerable {
            assert!(
                body.observation.is_complete_for_check(),
                "{version}: 고친 판인데 0 이 아니다"
            );
        }
    }
}

/// 표에 없는 펌웨어는 확인 필요다 — 그 근거로 펌웨어 레코드가 짚힌다(화면이 보드 · 판을 적는다).
#[test]
fn an_unlisted_firmware_is_unconfirmed_with_the_firmware_as_its_evidence() {
    let mut dell = board("0X3D66", "2.19.0");
    dell.board_vendor = "Dell Inc.".into();
    let body = firmware_eval(fw_one(dell));
    assert!(body.issues.is_empty(), "{:?}", body.issues);
    assert!(body.verdicts.is_empty());
    assert_eq!(body.observation.unconfirmed.len(), 1);
    assert!(!body.observation.is_complete_for_check());
    assert!(body
        .evidence
        .iter()
        .any(|e| e.subject == Subject::Firmware && e.rule == "fw"));
}

/// DMI 가 없는 자리(0건 · **거부 아님**)는 룰의 *"펌웨어를 읽지 못했다"* 줄로 6 이다 — 엔진이 거부로 세지 않으니
/// 그 줄이 없으면 0 이 된다. 이 꼴의 룰은 그 줄을 빼지 않는다(가이드).
#[test]
fn no_firmware_record_is_unconfirmed_by_the_rule_not_by_a_denial() {
    let body = firmware_eval(remedy_artifacts::Harvest::default());
    assert!(body.issues.is_empty(), "{:?}", body.issues);
    assert!(body.verdicts.is_empty());
    assert_eq!(body.observation.denied_dirs, 0);
    assert_eq!(body.observation.unconfirmed.len(), 1);
    assert!(!body.observation.is_complete_for_check());
}

/// 판이 판 꼴이 아니면(`v 3.1` · HPE 의 `U46 v2.80`) **재지 못한 것**이다 — 0 이 아니다.
#[test]
fn a_version_that_is_not_a_version_is_unreadable_not_fixed() {
    for version in ["v 3.1", "U46 v2.80 (07/18/2025)"] {
        let body = firmware_eval(fw_one(board("X13DEG-QT", version)));
        assert!(
            body.issues.iter().any(|i| i.contains(version)),
            "{version}: 읽지 못한 판을 알리지 않았다 — {:?}",
            body.issues
        );
        assert!(body.verdicts.is_empty(), "{version}");
        assert!(
            !body.observation.is_complete_for_check(),
            "{version}: 재지 못한 판으로 0 을 냈다"
        );
    }
}

// ─────────────────────────────────────────── 영어 화면의 짝 (2026-12-07 · 목표 remedy_언어통일_콘솔안내 L4)
//
// 평가기가 두 말로 짓는 사유 — 버전을 견주지 못함(네 연산자 × 세 갈래 · 따옴표 없이 적은 값은
// `a_version_written_without_quotes_is_refused_at_evaluation_too`)과 채우지 않는 필드(절 둘 × 플랫폼 축
// 둘). `scan.json` 의 `issues` 는 한국어 그대로이고(아래 기대 줄이 바뀌기 전의 바이트다), 영어는 직렬화하지 않는
// `lines_en` 으로 화면에만 간다(`ScanBody::line_in`).

/// 한글(음절 · 자모)이 있는가. 장식(`·` · `—`)은 언어가 아니라 영어 화면에도 나오므로 `is_ascii` 로 재지 않는다.
fn has_hangul(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(c,
            '\u{1100}'..='\u{11FF}' | '\u{3130}'..='\u{318F}' | '\u{A960}'..='\u{A97F}'
            | '\u{AC00}'..='\u{D7A3}' | '\u{D7B0}'..='\u{D7FF}')
    })
}

/// 줄(사유 · 그룹의 제외 사유)마다 영어 짝이 있고(입력 값이 모두 ASCII 라 한글 0) 한국어 화면은 산출물의 줄
/// 그대로다. 짝은 실린 줄에만 있고, 직렬화한 본문(`scan.json`)에는 짝이 없으며 키도 이 칸이 생기기 전과 같다.
fn assert_english_twins(body: &remedy_sdk::artifact::ScanBody) {
    use remedy_sdk::i18n::Lang;
    let excluded: Vec<&String> = body
        .groups
        .iter()
        .filter_map(|g| g.excluded_reason.as_ref())
        .collect();
    assert!(!body.issues.is_empty() || !excluded.is_empty());
    for ko in body.issues.iter().chain(excluded.iter().copied()) {
        assert_eq!(body.line_in(ko, Lang::Ko), ko);
        let en = body.line_in(ko, Lang::En);
        assert_ne!(en, ko, "영어 짝이 없다: {ko}");
        assert!(!has_hangul(en), "영어 짝에 한글: {en}");
    }
    assert!(
        body.lines_en
            .keys()
            .all(|k| body.issues.contains(k) || excluded.contains(&k)),
        "실리지 않은 줄의 짝이 남았다: {:?}",
        body.lines_en
    );
    let json = serde_json::to_value(body).expect("직렬화");
    // 키의 차례는 serde_json 의 기능(preserve_order)이 정하므로 집합으로 견준다.
    let keys: std::collections::BTreeSet<&str> = json
        .as_object()
        .expect("본문")
        .keys()
        .map(String::as_str)
        .collect();
    // `issues` 는 비면 키가 없다(`skip_serializing_if`) — 제외 사유만 있는 본문이 그렇다.
    let want: std::collections::BTreeSet<&str> = [
        "evidence",
        "groups",
        "verdicts",
        "verdict_rules",
        "issues",
        "observation",
        "scan_roots",
    ]
    .into_iter()
    .filter(|k| *k != "issues" || !body.issues.is_empty())
    .collect();
    assert_eq!(keys, want, "scan.json 본문의 키가 바뀌었다");
    if !body.issues.is_empty() {
        assert_eq!(json["issues"], serde_json::json!(body.issues));
    }
    let text = serde_json::to_string(body).expect("직렬화");
    for en in body.lines_en.values() {
        assert!(
            !text.contains(en.as_str()),
            "영어 짝이 scan.json 에 실렸다: {en}"
        );
    }
}

/// 브라우저 확장 레코드 여럿의 평가 — 줄의 정렬 · 중복 지움을 지나도 짝이 따라가는지 본다.
fn ext_eval_many(versions: &[&str], yaml: &str) -> remedy_sdk::artifact::ScanBody {
    let mut o = Observations::default();
    let recs: Vec<_> = versions.iter().map(|v| ext(v)).collect();
    o.put(Subject::BrowserExtension, &recs);
    let env = remedy_artifacts::assemble(
        "r".into(),
        "2026-08-20T00:00:00Z".into(),
        HostInfo {
            hostname: "H".into(),
            os: "windows".into(),
            version: "10".into(),
            arch: "amd64".into(),
        },
        CoreInfo {
            version: "0".into(),
            build: "d".into(),
        },
        &ext_scope(),
        o,
    );
    evaluate(
        &Snapshot::from_envelope(&env),
        &manifest(yaml),
        &ext_scope(),
    )
    .unwrap()
}

#[test]
fn every_version_reason_has_an_english_twin_and_its_korean_is_unchanged() {
    // (연산자, 읽는 값, 못 읽는 값, 한국어의 '어떻게', 한국어 낱말). 못 읽는 값은 모두 `1` 로 끝나 조사가 `을` 이다.
    let cases = [
        (
            "version_lt",
            "8.2.29",
            "8.2.29-1",
            "version_lt 는 점으로 나눈 숫자만 비교합니다(예: 8.2.29). 사전 배포 꼬리(RC1 · -dev)와 \
             패키지 개정(-1ubuntu1)은 순서가 서로 반대여서 받지 않습니다",
            "버전",
        ),
        (
            "pkg_version_lt",
            "8.2.29",
            "8.2_1",
            "pkg_version_lt 는 배포판이 적는 판을 비교합니다(예: 8.1.2-1ubuntu2.28 · 1:2.38.1-5+deb12u3). \
             숫자로 시작해야 하고, `_` 는 받지 않습니다 — apk 는 `_alpha` 를 그 판보다 낮게 읽고 dpkg 의 \
             규칙은 높게 읽어 **순서가 반대**입니다",
            "판",
        ),
        (
            "rpm_version_lt",
            "8.0.30-8.el9_8.1",
            "x8.1",
            "rpm_version_lt 는 RPM 이 적는 판을 비교합니다(예: 0:8.0.30-8.el9_8.1 · \
             7.4.33-8.module+el8.10.0+25117+30337cca). 숫자로 시작해야 합니다",
            "판",
        ),
        (
            "apk_version_lt",
            "10.3_p1-r2",
            "10.3_p1",
            "apk_version_lt 는 apk 가 적는 판을 비교합니다(예: 10.3_p1-r2 · 3.21.3-r0). 숫자로 시작하고 \
             `-r개정` 으로 끝나야 하며, 접미사는 소문자 alpha · beta · pre · rc · cvs · svn · git · hg · p \
             뿐입니다",
            "판",
        ),
    ];
    for (op, good, bad, how, noun) in cases {
        // (관측 값, 룰이 적은 값, 바뀌기 전 한국어 줄, 영어의 첫머리)
        let branches = [
            (
                bad,
                good,
                format!("'version' 의 값 '{bad}' 을 {noun}으로 읽지 못했습니다 — {how}"),
                format!("The value '{bad}' of 'version' could not be read as a version — "),
            ),
            (
                good,
                bad,
                format!("룰이 적은 '{bad}' 을 {noun}으로 읽지 못했습니다 — {how}"),
                format!("The value '{bad}' written in the rule could not be read as a version — "),
            ),
            (
                bad,
                bad,
                format!(
                    "'version' 의 값 '{bad}' 과 룰이 적은 '{bad}' 을 모두 {noun}으로 읽지 못했습니다 — {how}"
                ),
                format!(
                    "Neither the value '{bad}' of 'version' nor the value '{bad}' written in the \
                     rule could be read as a version — "
                ),
            ),
        ];
        for (actual, rule, ko, en_head) in branches {
            let yaml = VERSION_MANIFEST.replace(
                "op: version_lt, value: \"8.2.29\"",
                &format!("op: {op}, value: \"{rule}\""),
            );
            let body = ext_eval_with(actual, &yaml);
            assert_eq!(body.issues, vec![ko.clone()], "{op} · {actual} · {rule}");
            assert_english_twins(&body);
            let en = body.line_in(&ko, remedy_sdk::i18n::Lang::En);
            assert!(en.starts_with(&en_head), "{op}: {en}");
            assert!(en.contains(op), "어느 연산자인지 말하지 않는다: {en}");
        }
    }
}

/// **관측 값이 기록의 이진 값 표기(상한 초과)면** 버전 사유의 영어와 관측의 '견주지 못한 값' 줄은 꼬리만 영어로
/// 옮긴다(목표 remedy_언어통일_콘솔안내 L4 · 2026-12-09). 한국어 줄과 기록(`unreadable_versions`)은 표기 그대로다.
#[test]
fn an_over_cap_binary_value_in_a_version_reason_is_shown_in_the_screen_language() {
    use remedy_sdk::i18n::Lang;
    let over_cap = remedy_sdk::artifact::binary_placeholder(307_200, true);
    let body = ext_eval_with(&over_cap, VERSION_MANIFEST);
    assert_eq!(body.issues.len(), 1, "{:?}", body.issues);
    let ko = &body.issues[0];
    assert!(ko.contains("'<binary 307200 bytes, 상한 초과>'"), "{ko}");
    assert_english_twins(&body);
    let en = body.line_in(ko, Lang::En);
    assert!(
        en.starts_with(
            "The value '<binary 307200 bytes, over the cap>' of 'version' could not be read"
        ),
        "{en}"
    );
    assert_eq!(
        body.observation.unreadable_versions,
        vec![over_cap.clone()],
        "기록은 표기 그대로"
    );
    let listed = |lang| {
        body.observation
            .reasons_in(lang)
            .into_iter()
            .find(|l| l.contains("binary"))
            .unwrap_or_default()
    };
    assert!(
        listed(Lang::Ko).ends_with(": <binary 307200 bytes, 상한 초과>"),
        "{}",
        listed(Lang::Ko)
    );
    let en_list = listed(Lang::En);
    assert!(
        en_list.ends_with(": <binary 307200 bytes, over the cap>"),
        "{en_list}"
    );
    assert!(!has_hangul(&en_list), "영어 화면에 한글이 있다: {en_list}");
}

#[test]
fn the_english_twin_follows_the_reason_through_absorb_sort_and_dedup() {
    // 룰이 적은 값을 못 읽은 술어(플러그인의 결함)가 앞에 서고 형제 술어가 거짓으로 정한 `all` — 그 이유는 결과를
    // 가르지 않아 관측에는 실리지 않고, `absorb` 의 플러그인 갈래로 메시지가 된다. 짝이 따라간다.
    let swap = |version_value: &str| {
        VERSION_MANIFEST.replace(
            "        - { field: ext_id,  op: equals,     value: \"abc\" }\n        \
             - { field: version, op: version_lt, value: \"8.2.29\" }\n",
            &format!(
                "        - {{ field: version, op: version_lt, value: \"{version_value}\" }}\n        \
                 - {{ field: ext_id,  op: equals,     value: \"zzz\" }}\n"
            ),
        )
    };
    let yaml = swap("8.2.29-1");
    assert_ne!(yaml, VERSION_MANIFEST, "바꿀 자리를 찾지 못했다");
    let body = ext_eval_with("8.2.28", &yaml);
    assert!(body.observation.unreadable_versions.is_empty());
    assert_eq!(body.issues.len(), 1, "{:?}", body.issues);
    assert!(
        body.issues[0].starts_with("룰이 적은 '8.2.29-1'"),
        "{:?}",
        body.issues
    );
    assert_english_twins(&body);

    // 레코드의 사정(관측 값을 못 읽음)이 결과를 가르지 않았으면 이유를 버린다 — 짝도 남지 않는다.
    let body = ext_eval_with("8.2.28-1", &swap("8.2.29"));
    assert!(body.issues.is_empty(), "{:?}", body.issues);
    assert!(
        body.lines_en.is_empty(),
        "버린 이유의 짝: {:?}",
        body.lines_en
    );

    // 레코드 넷 — 같은 값 둘은 한 줄로 지워지고 줄은 정렬된다. 줄마다 제 값의 짝이다.
    let values = ["8.2.28-1", "8.2.28-1", "7.0-dev1", "8.2.0RC1"];
    let body = ext_eval_many(&values, VERSION_MANIFEST);
    assert_eq!(body.issues.len(), 3, "{:?}", body.issues);
    let mut sorted = body.issues.clone();
    sorted.sort();
    assert_eq!(body.issues, sorted);
    assert_english_twins(&body);
    for v in ["8.2.28-1", "7.0-dev1", "8.2.0RC1"] {
        let at = format!("'{v}'");
        let ko = body
            .issues
            .iter()
            .find(|i| i.contains(&at))
            .unwrap_or_else(|| panic!("{v} 의 줄이 없다: {:?}", body.issues));
        assert!(
            body.line_in(ko, remedy_sdk::i18n::Lang::En).contains(&at),
            "{v} 의 줄에 다른 값의 짝이 붙었다"
        );
    }
}

/// 채우지 않는 필드를 `where` 나 `exclude` 에 쓴 룰.
fn unfilled_manifest(field: &str, in_exclude: bool) -> String {
    let clause = if in_exclude {
        format!(
            "where: [{{ field: path, op: ends_with, value: 'evil.js' }}]\n    \
             exclude: [{{ field: '{field}', op: exists }}]"
        )
    } else {
        format!("where: [{{ field: '{field}', op: exists }}]")
    };
    format!(
        r#"
schema_version: 1
id: unfilled
version: 1.0.0
min_core: '1.0.0'
platforms: [windows, linux]
name: {{ en: 'unfilled' }}
scan_roots: ['c:\users\t\appdata\local\programs']
subjects: [file]
detect:
  - id: signed
    subject: file
    {clause}
verdict: {{ require: 'signed' }}
"#
    )
}

#[test]
fn the_unfilled_field_line_has_an_english_twin_on_every_branch() {
    let why = |field: &str| {
        Subject::NOT_POPULATED_YET
            .iter()
            .find(|(_, f, _, _)| *f == field)
            .map(|(_, _, _, w)| *w)
            .expect("카탈로그의 이유")
    };
    let (streams, signature) = (why("streams"), why("signature"));
    let mut linux = scope();
    linux.platform = Platform::Linux;
    let where_tail = "이 술어는 언제나 거짓입니다";
    let exclude_tail = "exclude 라 제외가 일어나지 않습니다. 걸러 내려던 것이 그대로 남습니다";
    // (필드, exclude 인가, 평가 범위, 바뀌기 전 한국어 줄, 영어에 있어야 할 조각)
    let cases = [
        (
            "streams",
            false,
            scope(),
            format!(
                "'signed' 가 'streams' 를 보는데 이 코어는 그 필드를 채우지 않습니다 — {where_tail}. {}",
                streams.ko()
            ),
            format!(
                "does not fill that field — this predicate is always false. {}",
                streams.en()
            ),
        ),
        (
            "streams",
            true,
            scope(),
            format!(
                "'signed' 가 'streams' 를 보는데 이 코어는 그 필드를 채우지 않습니다 — {exclude_tail}. {}",
                streams.ko()
            ),
            format!(
                "does not fill that field — it is in exclude, so nothing is excluded. What it meant to \
                 filter out stays. {}",
                streams.en()
            ),
        ),
        (
            "signature.subject",
            false,
            linux.clone(),
            format!(
                "'signed' 가 'signature.subject' 를 보는데 이 코어는 linux 에서 그 필드를 채우지 않습니다 — \
                 {where_tail}. {}",
                signature.ko()
            ),
            format!(
                "does not fill that field on linux — this predicate is always false. {}",
                signature.en()
            ),
        ),
        (
            "signature.subject",
            true,
            linux,
            format!(
                "'signed' 가 'signature.subject' 를 보는데 이 코어는 linux 에서 그 필드를 채우지 않습니다 — \
                 {exclude_tail}. {}",
                signature.ko()
            ),
            format!(
                "does not fill that field on linux — it is in exclude, so nothing is excluded. What it \
                 meant to filter out stays. {}",
                signature.en()
            ),
        ),
    ];
    let env = snapshot(observations(
        vec![file(&format!(r"{ROOT}\app-a\evil.js"))],
        vec![],
    ));
    let snap = Snapshot::from_envelope(&env);
    for (field, in_exclude, sc, ko, en_part) in cases {
        let body = evaluate(&snap, &manifest(&unfilled_manifest(field, in_exclude)), &sc).unwrap();
        assert_eq!(
            body.issues,
            vec![ko.clone()],
            "{field} · exclude {in_exclude}"
        );
        assert_english_twins(&body);
        let en = body.line_in(&ko, remedy_sdk::i18n::Lang::En);
        assert!(
            en.starts_with(&format!(
                "Detect rule 'signed' looks at '{field}', but this core "
            )),
            "{en}"
        );
        assert!(en.ends_with(&en_part), "{en}");
        if sc.platform == Platform::Windows {
            assert!(
                !en.contains(" on windows") && !en.contains(" on linux"),
                "어디서나 비는 필드인데 플랫폼을 붙였다: {en}"
            );
        }
    }
}

// ─────────────────────────────────────────── 영어 화면의 짝 — 나머지 (2026-12-07 · L4)
//
// 평가기의 나머지 한국어 — 사유 줄(YARA 를 평가하지 못함 · 다른 subject 필드 · in 의 value · 정규식 · gt/lt ·
// capture) · 그룹의 제외 사유 · 평가를 멈추는 오류 — 와 그 줄에 끼어드는 출처(엔진의 `YaraError` · capture 의
// `ExprError` · 판정식의 `ParseError`). 아래 한국어 기대는 모두 **바뀌기 전 글**이다(손으로 적었다 — 새 구현에서
// 짓지 않는다). 입력 값(규칙 id · 필드 · 값 · 파일 이름)은 ASCII 로 준다 — 영어 짝의 한글 0 이 입력 탓으로 흐려지지
// 않게. 평가로 닿지 않는 두 사유(뒤 단계의 연산자 · 필드 비교 밖의 연산자)는 단위 시험(`src/eval/tests.rs`)이 잰다.

use remedy_sdk::i18n::Lang;

/// 시험의 YARA 룰 — 공개 룰 · private 룰 · 그것을 쓰는 공개 룰. `rules/bad.yar` 는 컴파일되지 않는다.
fn lab_rules() -> Vec<(String, String)> {
    vec![
        (
            "rules/a.yar".into(),
            "rule marker { strings: $m = \"REMEDY-MARKER\" ascii condition: $m }\n\
             private rule hidden { condition: true }\n\
             rule shown { condition: hidden }\n"
                .into(),
        ),
        ("rules/bad.yar".into(), "rule x { condition".into()),
    ]
}

/// 파일 레코드 하나(`content_ref` 를 준다)와 규칙 `hit` 하나(`detect` 의 몸)로 평가한다. `rules` 면 YARA 룰을 싣는다.
fn probe(content_ref: Option<&str>, body: &str, rules: bool) -> remedy_sdk::artifact::ScanBody {
    let mut rec = file(&format!("{ROOT}\\app\\a.js"));
    rec.content_ref = content_ref.map(Into::into);
    let env = snapshot(observations(vec![rec], vec![]));
    let mut snap = Snapshot::from_envelope(&env);
    if rules {
        snap = snap.with_rules(&lab_rules());
    }
    let yaml = format!(
        r#"
schema_version: 1
id: probe
version: 0.1.0
min_core: "1.0.0"
platforms: [windows]
name: {{ en: "probe" }}
scan_roots: ["c:\\users\\t\\appdata\\local\\programs"]
subjects: [file]
detect:
  - id: hit
    subject: file
{body}
verdict:
  require: "hit"
"#
    );
    evaluate(&snap, &manifest(&yaml), &scope()).unwrap()
}

/// `where` 한 줄의 규칙.
fn probe_where(
    content_ref: Option<&str>,
    pred: &str,
    rules: bool,
) -> remedy_sdk::artifact::ScanBody {
    probe(content_ref, &format!("    where:\n      - {pred}"), rules)
}

/// 사유 줄이 꼭 이 한국어 하나이고(바뀌기 전 글) 영어 짝이 이 글이다. 짝 규율은 [`assert_english_twins`].
fn assert_reason(body: &remedy_sdk::artifact::ScanBody, ko: &str, en: &str) {
    assert_eq!(body.issues, vec![ko.to_string()]);
    assert_english_twins(body);
    assert_eq!(body.line_in(ko, Lang::En), en);
}

#[test]
fn every_yara_reason_has_an_english_twin_and_its_korean_is_unchanged() {
    let bad = remedy_detect::RuleSet::compile(&lab_rules())
        .failed
        .get("rules/bad.yar")
        .cloned()
        .expect("컴파일 실패");
    let placeholder = remedy_sdk::artifact::binary_placeholder(17, false);
    // 상한을 넘은 값의 표기 — 기록의 꼬리(`상한 초과`)는 그대로이고 영어 사유만 그것을 영어로 옮긴다(목표
    // remedy_언어통일_콘솔안내 L4 · 2026-12-09).
    let over_cap = remedy_sdk::artifact::binary_placeholder(307_200, true);
    assert_eq!(over_cap, "<binary 307200 bytes, 상한 초과>", "기록의 표기");
    // (본문 참조, 술어, 룰을 싣는가, 바뀌기 전 한국어 줄, 영어 짝)
    let cases: Vec<(Option<&str>, String, bool, String, String)> = vec![
        (
            Some("sha256:k"),
            "{ field: content_ref, op: yara }".into(),
            true,
            "yara 연산자의 value 는 'rules/<파일>.yar:<룰 이름>' 이어야 합니다".into(),
            "The value of the yara operator must be 'rules/<file>.yar:<rule name>'".into(),
        ),
        (
            Some("sha256:k"),
            "{ yara: \"rules/a.yar\" }".into(),
            true,
            "'rules/a.yar' 는 'rules/<파일>.yar:<룰 이름>' 형태가 아닙니다".into(),
            "'rules/a.yar' is not of the form 'rules/<file>.yar:<rule name>'".into(),
        ),
        (
            Some("sha256:k"),
            "{ yara: \"rules/a.yar:\" }".into(),
            true,
            "'rules/a.yar:' 는 'rules/<파일>.yar:<룰 이름>' 형태가 아닙니다".into(),
            "'rules/a.yar:' is not of the form 'rules/<file>.yar:<rule name>'".into(),
        ),
        (
            Some("sha256:k"),
            "{ yara: \"rules/a.yar:marker\" }".into(),
            false,
            "'rules/a.yar:marker' 를 평가하지 못했습니다 — 이 플러그인에 YARA 룰 파일이 실려 있지 않습니다"
                .into(),
            "'rules/a.yar:marker' could not be evaluated — this rule folder has no YARA rule files".into(),
        ),
        (
            Some("sha256:k"),
            "{ yara: \"rules/nope.yar:marker\" }".into(),
            true,
            "rules/nope.yar 이 플러그인에 없습니다 (있는 파일: rules/a.yar)".into(),
            "rules/nope.yar is not in this rule folder (files present: rules/a.yar)".into(),
        ),
        (
            Some("sha256:k"),
            "{ yara: \"rules/a.yar:nope\" }".into(),
            true,
            "rules/a.yar 에 'nope' 라는 룰이 없습니다".into(),
            "rules/a.yar has no rule named 'nope'".into(),
        ),
        (
            Some("sha256:k"),
            "{ yara: \"rules/bad.yar:x\" }".into(),
            true,
            format!("rules/bad.yar 를 컴파일하지 못했습니다: {bad}"),
            format!("rules/bad.yar could not be compiled: {bad}"),
        ),
        (
            Some("sha256:k"),
            "{ yara: \"rules/a.yar:hidden\" }".into(),
            true,
            "rules/a.yar 의 'hidden' 는 private 룰이라 결과에 나오지 않습니다 — 공개 룰을 가리켜야 합니다"
                .into(),
            "'hidden' in rules/a.yar is a private rule, so it never appears in the results — the \
             reference must point at a public rule"
                .into(),
        ),
        (
            None,
            "{ yara: \"rules/a.yar:marker\" }".into(),
            true,
            "'rules/a.yar:marker' 를 평가하지 못했습니다 — 이 관찰에 'content_ref' 가 없습니다".into(),
            "'rules/a.yar:marker' could not be evaluated — this record has no 'content_ref'".into(),
        ),
        (
            Some("sha256:k"),
            "{ yara: \"rules/a.yar:marker\" }".into(),
            true,
            "'rules/a.yar:marker' 를 평가하지 못했습니다 — 본문 참조 'sha256:k' 가 스냅샷에 없습니다 \
             (collect_extra 로 content 를 선언해야 합니다)"
                .into(),
            "'rules/a.yar:marker' could not be evaluated — the content reference 'sha256:k' is not in \
             the snapshot (content must be declared with collect_extra)"
                .into(),
        ),
        (
            Some(placeholder.as_str()),
            "{ yara: \"rules/a.yar:marker\" }".into(),
            true,
            "'rules/a.yar:marker' 를 평가하지 못했습니다 — 이진 값의 바이트가 스냅샷에 없습니다 (<binary 17 bytes>)"
                .into(),
            "'rules/a.yar:marker' could not be evaluated — the bytes of the binary value are not in the \
             snapshot (<binary 17 bytes>)"
                .into(),
        ),
        (
            Some(over_cap.as_str()),
            "{ yara: \"rules/a.yar:marker\" }".into(),
            true,
            "'rules/a.yar:marker' 를 평가하지 못했습니다 — 이진 값의 바이트가 스냅샷에 없습니다 (<binary 307200 bytes, 상한 초과>)"
                .into(),
            "'rules/a.yar:marker' could not be evaluated — the bytes of the binary value are not in the \
             snapshot (<binary 307200 bytes, over the cap>)"
                .into(),
        ),
        (
            Some("sha256:k"),
            "{ field: \"file(path).sha256\", op: yara, value: \"rules/a.yar:marker\" }".into(),
            true,
            "다른 subject 를 참조하는 필드 'file(path).sha256' 는 지원하지 않습니다".into(),
            "Field 'file(path).sha256', which refers to another subject, is not supported".into(),
        ),
    ];
    for (content_ref, pred, rules, ko, en) in cases {
        let body = probe_where(content_ref, &pred, rules);
        assert_reason(&body, &ko, &en);
        // 재지 못한 것으로 남는다 — 말만 바뀌었다.
        assert_eq!(body.observation.unevaluated_rules.len(), 1, "{pred}");
    }
}

#[test]
fn every_field_reason_has_an_english_twin_and_its_korean_is_unchanged() {
    let path = format!("{ROOT}\\app\\a.js");
    // 패턴은 값으로 준다 — 리터럴이면 린트(`invalid_regex`)가 컴파일 전에 막는다.
    let unclosed = String::from("(unclosed");
    let regex_error = regex::Regex::new(&unclosed).unwrap_err().to_string();
    assert!(!has_hangul(&regex_error), "{regex_error}");
    let cases = [
        (
            "{ field: \"file(path).sha256\", op: equals, value: \"x\" }".to_string(),
            "다른 subject 를 참조하는 필드 'file(path).sha256' 는 지원하지 않습니다".to_string(),
            "Field 'file(path).sha256', which refers to another subject, is not supported".to_string(),
        ),
        (
            "{ field: path, op: in, value: \"a.js\" }".into(),
            "'path' 에 쓴 in 연산자의 value 가 목록이 아닙니다".into(),
            "The value of the in operator on 'path' is not a list".into(),
        ),
        (
            "{ field: path, op: matches, value: \"(unclosed\" }".into(),
            format!("정규식 '(unclosed' 가 올바르지 않습니다: {regex_error}"),
            format!("The regex '(unclosed' is not valid: {regex_error}"),
        ),
        (
            "{ field: path, op: gt, value: \"1\" }".into(),
            format!(
                "'path' 의 값 '{path}' 와 '1' 는 견줄 수 없습니다 — gt 는 크기(수)나 시각(RFC3339 UTC)만 비교합니다"
            ),
            format!(
                "The value '{path}' of 'path' and '1' cannot be compared — gt compares only sizes \
                 (numbers) or times (RFC3339 UTC)"
            ),
        ),
        (
            "{ field: path, op: lt, value: \"1\" }".into(),
            format!(
                "'path' 의 값 '{path}' 와 '1' 는 견줄 수 없습니다 — lt 는 크기(수)나 시각(RFC3339 UTC)만 비교합니다"
            ),
            format!(
                "The value '{path}' of 'path' and '1' cannot be compared — lt compares only sizes \
                 (numbers) or times (RFC3339 UTC)"
            ),
        ),
    ];
    for (pred, ko, en) in cases {
        let body = probe_where(None, &pred, false);
        assert_reason(&body, &ko, &en);
    }
}

#[test]
fn a_capture_reason_has_an_english_twin_and_its_korean_is_unchanged() {
    // 조건이 참인 레코드의 capture 가 풀리지 않는다 — 까닭(`ExprError`)이 사유 줄의 꼬리로 실린다.
    let cases = [
        (
            "path | basename | hex_decode",
            "규칙 'hit' 의 capture 'c': hex_decode: 16진수가 아닙니다",
            "Capture 'c' of detect rule 'hit': hex_decode: not hexadecimal",
        ),
        (
            "path | expand_env",
            "규칙 'hit' 의 capture 'c': expand_env 는 평가하지 않습니다 — 수집할 때의 환경이 결과에 담기지 않아 \
             같은 결과도 기계마다 답이 달라집니다",
            "Capture 'c' of detect rule 'hit': expand_env is not evaluated — the environment at collection \
             time is not in the results, so the same results would give a different answer on each machine",
        ),
    ];
    for (capture, ko, en) in cases {
        let body = probe(
            None,
            &format!(
                "    where:\n      - {{ field: path, op: ends_with, value: \"a.js\" }}\n    \
                 capture:\n      c: \"{capture}\""
            ),
            false,
        );
        assert!(
            body.evidence.is_empty(),
            "capture 가 풀리지 않은 레코드는 증거가 아니다"
        );
        assert_reason(&body, ko, en);
    }
}

#[test]
fn the_exclusion_reason_has_an_english_twin_and_scan_json_stays_korean() {
    // 파생 경로가 상한 밖 — 그룹이 제외되고 사유는 `scan.json` 에 한국어로 실린다. 영어는 같은 짝 지도로 화면에만.
    let outside = "c:\\windows\\temp\\x";
    let env = snapshot(observations(
        vec![file(&format!("{outside}\\evil.js"))],
        vec![task("A", outside)],
    ));
    let body = evaluate(
        &Snapshot::from_envelope(&env),
        &manifest(MANIFEST),
        &scope(),
    )
    .unwrap();
    let ko = "규칙 'payload' 의 파생 경로 'c:\\windows\\temp\\x' 가 scan_roots 밖입니다";
    assert_eq!(body.groups[0].excluded_reason.as_deref(), Some(ko));
    assert_english_twins(&body);
    assert_eq!(
        body.line_in(ko, Lang::En),
        "The derived path 'c:\\windows\\temp\\x' of detect rule 'payload' is outside scan_roots"
    );
    let json = serde_json::to_value(&body).expect("직렬화");
    assert_eq!(json["groups"][0]["excluded_reason"], serde_json::json!(ko));
}

/// 평가를 멈춘 오류 — 한국어 = 바뀌기 전 글 · 영어에 한글 없음 · `Display` 는 지금 화면 언어(이 시험 실행 파일은
/// 언어를 정하지 않아 영어다 — 실행 파일은 시작할 때 정한다).
fn assert_stop(e: &remedy_detect::EvalError, ko: &str, en: &str) {
    assert_eq!(e.0.ko(), ko);
    assert_eq!(e.0.en(), en);
    assert!(!has_hangul(e.0.en()), "{}", e.0.en());
    assert_eq!(remedy_sdk::i18n::current(), Lang::En);
    assert_eq!(e.to_string(), en, "Display 는 지금 화면 언어다");
}

fn stop_of(env: &ArtifactsEnvelope, yaml: &str, sc: &Scope) -> remedy_detect::EvalError {
    evaluate(&Snapshot::from_envelope(env), &manifest(yaml), sc).expect_err("평가를 멈춰야 한다")
}

#[test]
fn every_stopping_error_speaks_both_languages_and_its_korean_is_unchanged() {
    let empty = snapshot(Observations::default());
    // (매니페스트, 바뀌기 전 한국어, 영어)
    let cases = [
        (
            MANIFEST.replace(
                "  - id: task\n    subject: persistence",
                "  - id: task\n    subject: persistence\n    from: \"${payload.dir}\"",
            ),
            "규칙 참조에 순환이 있습니다: task · payload",
            "There is a cycle in the detect rule references: task · payload",
        ),
        (
            MANIFEST.replace("${task.payload_dir}", "${nope.dir}"),
            "규칙 'payload' 가 없는 규칙 'nope' 를 참조합니다",
            "Detect rule 'payload' refers to detect rule 'nope', which does not exist",
        ),
        (
            MANIFEST.replace(
                "require: \"task and payload\"",
                "require: \"task and ghost\"",
            ),
            "verdict.require 가 없는 규칙 'ghost' 를 참조합니다",
            "verdict.require refers to detect rule 'ghost', which does not exist",
        ),
        (
            MANIFEST.replace(
                "require: \"task and payload\"",
                "require: \"task > payload\"",
            ),
            "verdict.require 문법 오류: '>' 는 지원하지 않습니다. '>=' 만 씁니다",
            "verdict.require syntax error: '>' is not supported — use '>='",
        ),
    ];
    for (yaml, ko, en) in cases {
        assert_ne!(yaml, MANIFEST, "바꿀 자리를 찾지 못했다");
        assert_stop(&stop_of(&empty, &yaml, &scope()), ko, en);
    }

    // `verdict.unconfirmed` 의 두 갈래 — 없는 규칙 · 문법 오류(머리 `verdict.unconfirmed: ` 는 두 언어에 같다).
    let ext = ext_snapshot("8.2.30");
    for (from, to, ko, en) in [
        (
            "when: \"present\"",
            "when: \"ghost\"",
            "verdict.unconfirmed 가 없는 규칙 'ghost' 를 참조합니다",
            "verdict.unconfirmed refers to detect rule 'ghost', which does not exist",
        ),
        (
            "when: \"present\"",
            "when: \"present && old\"",
            "verdict.unconfirmed: verdict.require 문법 오류: 알 수 없는 문자: '&'",
            "verdict.unconfirmed: verdict.require syntax error: unknown character: '&'",
        ),
    ] {
        let yaml = review_manifest().replace(from, to);
        assert_ne!(yaml, review_manifest(), "바꿀 자리를 찾지 못했다");
        assert_stop(&stop_of(&ext, &yaml, &ext_scope()), ko, en);
    }
}

#[test]
fn too_many_groups_stops_in_both_languages() {
    // 부모 증거 하나가 그룹 하나다 — 513 개면 상한(512)을 넘는다.
    let tasks: Vec<PersistenceRecord> = (0..513)
        .map(|i| task(&format!("T{i}"), &format!("{ROOT}\\app-{i}")))
        .collect();
    let env = snapshot(observations(vec![], tasks));
    assert_stop(
        &stop_of(&env, MANIFEST, &scope()),
        "증거 그룹이 512개를 넘었습니다. 룰의 범위가 지나치게 넓습니다",
        "There are more than 512 evidence groups. The rule's scope is too broad",
    );
}

#[test]
fn every_verdict_syntax_error_speaks_both_languages() {
    // (식, 바뀌기 전 한국어, 영어) — 머리 없이. 머리는 `message()` 가 붙인다.
    let cases = [
        (
            "count(a) > 1",
            "'>' 는 지원하지 않습니다. '>=' 만 씁니다",
            "'>' is not supported — use '>='",
        ),
        (
            "count(a) >= 99999999999999999999999",
            "숫자가 너무 큽니다: 99999999999999999999999",
            "the number is too large: 99999999999999999999999",
        ),
        ("a && b", "알 수 없는 문자: '&'", "unknown character: '&'"),
        (
            "(a and b",
            "RParen 를 기대했으나 None",
            "expected RParen but found None",
        ),
        (
            "count(1) >= 1",
            "count( 안에 룰 id 가 아닌 Some(Num(1))",
            "count( holds Some(Num(1)), not a detect rule id",
        ),
        (
            "count(a) >= b",
            "숫자를 기대했으나 Some(Ident(\"b\"))",
            "expected a number but found Some(Ident(\"b\"))",
        ),
        ("a and", "예상치 못한 토큰: None", "unexpected token: None"),
        ("", "비어 있습니다", "it is empty"),
        (
            "a b",
            "끝까지 읽지 못했습니다 (1번째 토큰에서 멈춤)",
            "could not read to the end (stopped at token 1)",
        ),
    ];
    for (src, ko, en) in cases {
        let e = remedy_detect::verdict::parse(src).expect_err(src);
        assert_eq!(e.0.ko(), ko, "{src}");
        assert_eq!(e.0.en(), en, "{src}");
        assert!(!has_hangul(e.0.en()), "{src}");
        let m = e.message();
        assert_eq!(m.ko(), format!("verdict.require 문법 오류: {ko}"));
        assert_eq!(m.en(), format!("verdict.require syntax error: {en}"));
        assert_eq!(e.to_string(), m.ko(), "Display 는 한국어다");
    }
}

#[test]
fn every_capture_error_speaks_both_languages() {
    use remedy_sdk::catalog::CaptureFn;
    let all = CaptureFn::ALL
        .iter()
        .map(|c| c.id())
        .collect::<Vec<_>>()
        .join(" · ");
    let big_hex = "00".repeat((1 << 20) + 1);
    let big_b64 = "A".repeat(4 * ((1 << 20) / 3 + 2));
    // (식, 값, 바뀌기 전 한국어, 영어)
    let cases = [
        (
            "",
            "x",
            "capture 표현식이 비어 있습니다".to_string(),
            "The capture expression is empty".to_string(),
        ),
        (
            "v | dirnmae",
            "x",
            format!("capture 함수 'dirnmae' 는 없습니다. 쓸 수 있는 것: {all}"),
            format!("There is no capture function 'dirnmae'. Options: {all}"),
        ),
        (
            "v | expand_env",
            "x",
            "expand_env 는 평가하지 않습니다 — 수집할 때의 환경이 결과에 담기지 않아 같은 결과도 기계마다 답이 \
             달라집니다"
                .into(),
            "expand_env is not evaluated — the environment at collection time is not in the results, so \
             the same results would give a different answer on each machine"
                .into(),
        ),
        (
            "v | hex_decode",
            "abc",
            "hex_decode: 길이가 홀수입니다".into(),
            "hex_decode: the length is odd".into(),
        ),
        (
            "v | hex_decode",
            big_hex.as_str(),
            "hex_decode: 결과가 상한을 넘습니다".into(),
            "hex_decode: the result exceeds the limit".into(),
        ),
        (
            "v | hex_decode",
            "zz",
            "hex_decode: 16진수가 아닙니다".into(),
            "hex_decode: not hexadecimal".into(),
        ),
        (
            "v | hex_decode",
            "az",
            "hex_decode: 16진수가 아닙니다".into(),
            "hex_decode: not hexadecimal".into(),
        ),
        (
            "v | base64_decode",
            big_b64.as_str(),
            "base64_decode: 결과가 상한을 넘습니다".into(),
            "base64_decode: the result exceeds the limit".into(),
        ),
    ];
    let none = std::collections::BTreeMap::new();
    for (expression, value, ko, en) in cases {
        let rec = serde_json::json!({ "v": value });
        let e = remedy_detect::expr::capture(expression, &rec, &none).expect_err(expression);
        assert_eq!(e.message.ko(), ko, "{expression}");
        assert_eq!(e.message.en(), en, "{expression}");
        assert!(!has_hangul(e.message.en()), "{expression}");
        assert_eq!(e.to_string(), ko, "Display 는 한국어다");
    }
    // 디코더(base64 크레이트)의 까닭은 그 말 그대로 두 언어에 같다.
    let rec = serde_json::json!({ "v": "!!!" });
    let e = remedy_detect::expr::capture("v | base64_decode", &rec, &none).unwrap_err();
    assert!(e.message.ko().starts_with("base64_decode: "), "{e}");
    assert_eq!(e.message.ko(), e.message.en());
    assert!(!has_hangul(e.message.en()));
}

// ─────────────────────────────────────────── 짝 없는 한국어가 늘지 않는다 (2026-12-07)

/// Rust 원문의 낱말 읽기 — `remedy-sdk` 의 lint 시험과 같은 파일(`two_language_tests` 가 `#[cfg(test)]` 모듈로
/// 쓴다).
#[path = "../../remedy-sdk/src/lint/rust_tokens.rs"]
mod rust_tokens;

/// **영어 짝 없는 한글 리터럴이 늘지 않는다** — `remedy-sdk` 의 `two_language_tests::korean_only_texts_do_not_grow`
/// 를 이 크레이트와 그것이 싣는 엔진 래퍼(`remedy-yara`)에 맞춘 것이다.
///
/// 두 크레이트의 원문(시험 · 주석 밖) 전부에서 한글이 든 문자열 리터럴(이스케이프를 푼 글)을 파일마다 센다. 빼는
/// 것은 두 말을 짓는 자리의 한국어 인자뿐이다 — `Text::new(한국어, 영어)` 와 엔진의 `YaraError::new(한국어, 영어)`
/// (`remedy-yara` 는 `remedy-sdk` 를 들이지 않고 두 칸을 든다). 평가기가 짓는 글(사유 줄 · 제외 사유 · 평가를
/// 멈추는 오류)과 그 줄에 끼어드는 출처는 모두 두 말이라 기대는 파일마다 0 이다.
///
/// 이 시험이 판정하는 글은 둘이다 — 두 말 자리의 한국어 인자 밖에 한글 리터럴이 없는지, 영어 인자 안 리터럴에
/// 한글이 없는지(읽기가 무너지지 않았는지 보는 단언은 따로 있다). 영어 인자에 영어가 실제로 들어 있는지는 보지
/// 않는다 — 런타임 시험(이 파일의 두 말 시험 · `eval/tests.rs` · `remedy-yara` 의 `two_language_tests`)이 본다.
mod korean_only_texts {
    use super::has_hangul;
    use super::rust_tokens::{arg_ranges, call_sites, crate_sources, id, p, Tok};
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

    /// 두 말을 짓는 자리의 경로 — 한국어가 첫째 인자, 영어가 둘째다.
    const TWO_LANGUAGE: [[&str; 2]; 2] = [["Text", "new"], ["YaraError", "new"]];

    /// 파일 하나에서 (짝 없는 한글 리터럴, 두 말 자리 수). 두 말 자리의 영어 인자 안 리터럴에 한글이 있으면 멈춘다.
    fn lone_korean(file: &str, t: &[Tok]) -> (Vec<String>, usize) {
        let mut paired = BTreeSet::new();
        let mut sites = 0;
        for path in TWO_LANGUAGE {
            for open in call_sites(t, &path) {
                let args = arg_ranges(t, open);
                assert_eq!(
                    args.len(),
                    2,
                    "{file}: {}::{} 의 인자: {args:?}",
                    path[0],
                    path[1]
                );
                if let Some(Tok::Str(s)) = t[args[1].clone()]
                    .iter()
                    .find(|x| matches!(x, Tok::Str(s) if has_hangul(s)))
                {
                    panic!("{file}: 두 말의 영어 자리에 한글 {s:?}");
                }
                paired.extend(args[0].clone());
                sites += 1;
            }
            // 이름만 넘기기(함수 포인터) · 별칭은 이 시험이 그 자리를 찾지 못한다 — 부르는 자리만 둔다.
            let words = (0..t.len())
                .filter(|&k| t[k..].starts_with(&[id(path[0]), p(':'), p(':'), id(path[1])]))
                .count();
            let calls = call_sites(t, &path).len();
            assert_eq!(
                words, calls,
                "{file}: {}::{} 를 부르지 않고 쓴다",
                path[0], path[1]
            );
            assert!(
                !(0..t.len()).any(|k| t[k..].starts_with(&[id(path[0]), id("as")])),
                "{file}: {} 의 별칭 — 이 시험이 그 자리를 찾지 못한다",
                path[0]
            );
        }
        let lone = t
            .iter()
            .enumerate()
            .filter_map(|(k, x)| match x {
                Tok::Str(s) if has_hangul(s) && !paired.contains(&k) => Some(s.clone()),
                _ => None,
            })
            .collect();
        (lone, sites)
    }

    /// 파일마다 짝 없는 한글 리터럴의 수(`크레이트/파일`). 여기 없는 파일은 0 이다.
    const KOREAN_ONLY: [(&str, usize); 0] = [];

    #[test]
    fn korean_only_texts_do_not_grow() {
        let detect = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let yara = Path::new(env!("CARGO_MANIFEST_DIR")).join("../remedy-yara/src");
        let mut got: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut sites = 0;
        for (krate, src, test_mod) in [
            ("remedy-detect", detect, "eval/tests"),
            ("remedy-yara", yara, "two_language_tests"),
        ] {
            let (sources, test_mods) = crate_sources(&src);
            assert!(
                test_mods.contains(test_mod) && !sources.keys().any(|f| f.starts_with(test_mod)),
                "{krate}: 시험 모듈을 가르지 못했다: {test_mods:?}"
            );
            assert!(
                sources.contains_key("lib.rs"),
                "{krate}: {:?}",
                sources.keys()
            );
            for (file, t) in &sources {
                let (lone, n) = lone_korean(&format!("{krate}/{file}"), t);
                sites += n;
                if !lone.is_empty() {
                    got.insert(format!("{krate}/{file}"), lone);
                }
            }
        }
        // 두 크레이트의 두 말 자리 — 이보다 적게 찾으면 읽기가 무너진 것이다(판정이 공허하다).
        assert!(sites >= 50, "두 말 자리를 {sites} 곳만 찾았다");
        let want: BTreeMap<String, usize> = KOREAN_ONLY
            .into_iter()
            .map(|(f, n)| (f.to_string(), n))
            .collect();
        let counts: BTreeMap<String, usize> =
            got.iter().map(|(f, v)| (f.clone(), v.len())).collect();
        assert_eq!(
            counts, want,
            "영어 짝 없는 한글 리터럴 — 새 문구는 Text::new(한국어, 영어) 로 두 말을 함께 짓는다: {got:#?}"
        );
    }
}
