//! 연동 계약(`docs/연동-계약.md`)의 동작 시험 — 약속마다 실제 실행 파일로 시나리오를 돈다.
//!
//! **다른 프로그램이 remedy 를 부를 때 기대는 것은 종료 코드 · 결과 파일 · `--events` 줄이다.** 내부 함수를 부르면
//! 인자 해석과 명령의 갈림길을 지나지 않으므로, 부르는 쪽이 겪는 길을 그대로 지나도록 바이너리를 띄운다.
//!
//! - 시험 이름은 문서 `contract:tests` 블록의 둘째 칸과 같아야 한다 — `cargo xtask contract` 가 양방향으로 댄다.
//! - 시험마다 자기 임시 폴더(이름에 시험 이름)를 쓰고, 상태 폴더는 늘 `--state-dir` 로 그 안에 둔다 — 이 기계의 기본
//!   상태 폴더(`%PROGRAMDATA%\remedy` · `/var/lib/remedy`)를 건드리지 않는다.
//! - 표준 입력은 늘 닫힌 채(터미널 아님)로 띄운다 — 무인 호출이 겪는 자리다.
//! - 공개키 없이 지은 개발 빌드로 돈다 — 서명 갈래(5)는 재지 않는다(문서 §8).
//! - 치료하는 시험은 임시 폴더의 파일 하나를 격리한다. 그 폴더는 보호 경로가 아니고, Windows · 리눅스 모두 같은 길로
//!   돈다(`restore_list.rs` · `apply.rs` 와 같다) — 그래서 OS 로 가린 시험이 없다.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// `cargo` 가 이 시험에 넣어 주는 제품 바이너리 경로.
const EXE: &str = env!("CARGO_BIN_EXE_remedy");

/// 엔진 버전 — `Cargo.toml` 의 `[workspace.package] version`. 이 크레이트도 그 값을 받는다.
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// 치료 대상의 내용 — 되돌린 뒤 바이트까지 견준다. 무해한 글이다.
const BODY: &[u8] = b"remedy contract test payload\n";

/// 실행 한 번의 결과.
struct Out {
    code: i32,
    stdout: String,
    stderr: String,
    /// 표준 출력 + 표준 오류 — 단정이 틀렸을 때 보이는 용도다(문구는 계약 밖이라 대개 단정하지 않는다).
    text: String,
}

/// 바이너리를 그 화면 언어로 띄운다. 관리자 문은 `REMEDY_ELEVATION` 으로 지난다(다른 통합 시험과 같다).
fn remedy(lang: &str, args: &[&str]) -> Out {
    remedy_as("yes", lang, args)
}

/// [`remedy`] 의 권한을 고른다 — `elevation` 은 `REMEDY_ELEVATION` 값(`yes` · `no`, 개발 빌드 전용).
fn remedy_as(elevation: &str, lang: &str, args: &[&str]) -> Out {
    let o = Command::new(EXE)
        .args(args)
        .env("REMEDY_ELEVATION", elevation)
        .env("REMEDY_LANG", lang)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("{EXE} 실행 실패: {e}"));
    let stdout = String::from_utf8_lossy(&o.stdout).to_string();
    let stderr = String::from_utf8_lossy(&o.stderr).to_string();
    let text = format!("{stdout}{stderr}");
    Out {
        code: o.status.code().unwrap_or(-1),
        stdout,
        stderr,
        text,
    }
}

/// 홑따옴표 YAML 스칼라에 넣을 경로. 그 안에서 `'` 는 `''` 로 적는다 — 역슬래시는 그대로 둔다.
fn sq(p: &Path) -> String {
    p.to_string_lossy().replace('\'', "''")
}

/// 지금 엔진보다 높은 버전 — 메이저 하나 위.
fn next_major() -> String {
    let major: u64 = VERSION
        .split('.')
        .next()
        .and_then(|m| m.parse().ok())
        .unwrap_or_else(|| panic!("엔진 버전 '{VERSION}' 의 메이저를 읽지 못했다"));
    format!("{}.0.0", major + 1)
}

/// 시험 하나의 작업 폴더. 시작할 때 비우고 끝나면 지운다.
struct Lab {
    dir: PathBuf,
}

impl Lab {
    fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join("remedy-cli-contract").join(test);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("작업 폴더");
        Self { dir }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.join(rel)
    }

    fn s(&self, rel: &str) -> String {
        self.path(rel).to_string_lossy().to_string()
    }

    /// 이 시험의 상태 폴더.
    fn state(&self) -> String {
        self.s("state")
    }

    /// 무해한 파일 하나만 든 트리 — 룰이 찾을 것이 없다.
    fn clean_tree(&self) -> PathBuf {
        let app = self.path("tree").join("app");
        std::fs::create_dir_all(&app).expect("트리");
        std::fs::write(app.join("readme.txt"), b"nothing to see\n").expect("무해한 파일");
        self.path("tree")
    }

    /// 룰이 찾는 대상 하나가 더 든 트리. 대상의 경로를 돌려준다.
    fn infected_tree(&self) -> PathBuf {
        let tree = self.clean_tree();
        let target = tree.join("app").join("payload.evil");
        std::fs::write(&target, BODY).expect("대상");
        target
    }

    /// `.evil` 로 끝나는 파일을 찾아 치료(격리)하는 최소 룰을 `file` 에 쓴다.
    fn rule_at(&self, file: &str, min_core: &str) -> String {
        let yaml = r#"schema_version: 1
id: contract-test
version: 1.0.0
min_core: 'MIN_CORE'
platforms: [windows, linux]
name: { ko: '계약 시험', en: 'contract test' }
scan_roots: ['ROOT']
subjects: [file]
detect:
  - id: junk
    subject: file
    where:
      - { field: path, op: ends_with, value: '.evil' }
verdict:
  require: 'junk'
remediate:
  remove:
    - { ref: junk }
"#
        .replace("MIN_CORE", min_core)
        .replace("ROOT", &sq(&self.path("tree")));
        let p = self.path(file);
        std::fs::write(&p, yaml).expect("룰");
        p.to_string_lossy().to_string()
    }

    /// [`Lab::rule_at`] 의 기본 — `plugin.yaml` · 이 엔진이 돌리는 `min_core`.
    fn rule(&self) -> String {
        self.rule_at("plugin.yaml", "1.0.0")
    }

    /// 대상이 바이트까지 그대로인가.
    fn intact(&self, target: &Path) -> bool {
        std::fs::read(target).is_ok_and(|b| b == BODY)
    }

    /// 격리물을 만들지 않았는가 — 바꾸지 않은 회차는 상태 폴더에 격리소가 없다.
    fn no_quarantine(&self) -> bool {
        !self.path("state").join("quarantine").exists()
    }

    /// 치료를 한 번 돌린다(`run --yes --out-dir`). 종료 1 과 대상이 사라진 것을 확인하고 그 회차 번호를 돌려준다.
    fn treat(&self, rule: &str, target: &Path) -> String {
        let out = self.s("treat-out");
        let o = remedy(
            "ko",
            &[
                "run",
                "--plugin",
                rule,
                "--yes",
                "--out-dir",
                &out,
                "--state-dir",
                &self.state(),
            ],
        );
        assert_eq!(o.code, 1, "치료가 서지 않았다\n{}", o.text);
        assert!(!target.exists(), "치료했는데 대상이 남았다\n{}", o.text);
        run_id_of(&self.path("treat-out").join("plan.json"))
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// JSON 파일 하나.
fn json(p: &Path) -> serde_json::Value {
    let text = std::fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// 결과 파일 봉투의 `run_id` — 비지 않은 문자열이어야 한다.
fn run_id_of(p: &Path) -> String {
    let v = json(p);
    let id = v["run_id"].as_str().unwrap_or_default().to_string();
    assert!(!id.is_empty(), "{} 의 run_id 가 비었다: {v}", p.display());
    id
}

/// 계약 문서의 `contract:<이름>` 블록 — 표의 몸 줄을 칸으로 나눈다(머리줄 · 구분줄은 뺀다). 문서나 블록이 없으면
/// 실패한다 — 건너뛰지 않는다.
fn contract_rows(name: &str) -> Vec<Vec<String>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/연동-계약.md");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let (begin, end) = (
        format!("<!-- contract:{name}:begin -->"),
        format!("<!-- contract:{name}:end -->"),
    );
    let body = text
        .split_once(begin.as_str())
        .and_then(|(_, rest)| rest.split_once(end.as_str()))
        .map(|(body, _)| body)
        .unwrap_or_else(|| panic!("계약 문서에 {name} 블록이 없다"));
    body.lines()
        .map(str::trim)
        .filter(|l| l.starts_with('|'))
        .skip(2)
        .map(|l| {
            l.trim_matches('|')
                .split(" | ")
                .map(|c| c.trim().trim_matches('`').to_string())
                .collect()
        })
        .collect()
}

#[test]
fn version_line_carries_engine_version() {
    // 받는 쪽은 첫 줄의 끝에서 둘째 낱말을 읽는다(문서 §7) — 제품 이름은 언어를 따르지만 그 자리는 같아야 한다.
    let parts: Vec<&str> = VERSION.split('.').collect();
    assert!(
        parts.len() == 3 && parts.iter().all(|p| p.parse::<u64>().is_ok()),
        "엔진 버전이 X.Y.Z 가 아니다: {VERSION}"
    );
    for lang in ["ko", "en"] {
        let o = remedy(lang, &["--version"]);
        assert_eq!(o.code, 0, "{lang}\n{}", o.text);
        let first = o.stdout.lines().next().unwrap_or_default().trim_end();
        assert!(
            first.ends_with(&format!(" {VERSION} (remedy)")),
            "{lang}: 첫 줄이 '<X.Y.Z> (remedy)' 로 끝나지 않는다: {first:?}"
        );
        let words: Vec<&str> = first.split_whitespace().collect();
        assert_eq!(
            words.iter().rev().nth(1).copied(),
            Some(VERSION),
            "{lang}: 끝에서 둘째 낱말이 엔진 버전이 아니다: {first:?}"
        );
    }
}

#[test]
fn documented_commands_are_recognized() {
    // 문서 commands 블록의 명령마다 모르는 옵션 하나를 붙여 부른다 — 4 이고 표준 오류에 'unknown option' 이 들면 그
    // 명령이 자기 인자 해석까지 갔다는 뜻이다(모르는 명령 · 하위 명령은 다른 문장으로 4 다). 모르는 옵션에서 먼저
    // 멈추므로 상태 폴더를 주지 않아도 이 기계의 기본 상태 폴더에 닿지 않는다.
    //
    // 뺀 둘 — `--version` 은 옵션을 읽지 않는다(`version_line_carries_engine_version` 이 본다). `verify` 는 인자를
    // 해석하기 전에 이 기계의 재부팅 뒤 재평가 예약을 지우므로 개발 PC 에서 돌리지 않는다
    // (`verify_after_remediation_is_zero` 가 본다).
    const SKIP: &[&str] = &["--version", "verify"];
    let rows = contract_rows("commands");
    assert!(!rows.is_empty(), "commands 블록에 몸 줄이 없다");
    let mut tried = Vec::new();
    for row in &rows {
        let cmd = row.first().map(String::as_str).unwrap_or_default();
        if SKIP.contains(&cmd) {
            continue;
        }
        let mut words: Vec<&str> = cmd.split_whitespace().collect();
        assert!(!words.is_empty(), "명령 칸이 비었다: {row:?}");
        words.push("--nope");
        let o = remedy("en", &words);
        assert_eq!(o.code, 4, "{cmd}: {}", o.text);
        assert!(
            o.stderr.contains("unknown option"),
            "{cmd}: 명령의 인자 해석까지 가지 않았다\n{}",
            o.text
        );
        tried.push(cmd);
    }
    assert!(
        tried.len() >= 5,
        "시험이 고른 명령이 다섯보다 적다 — 블록을 읽지 못했는가: {tried:?}"
    );
}

#[test]
fn unknown_option_is_usage_error() {
    let lab = Lab::new("unknown_option_is_usage_error");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let out = lab.s("out");
    let o = remedy(
        "ko",
        &[
            "scan",
            "--plugin",
            &rule,
            "--out-dir",
            &out,
            "--state-dir",
            &lab.state(),
            "--nope",
        ],
    );
    assert_eq!(o.code, 4, "{}", o.text);
    assert!(
        !lab.path("out").exists(),
        "검사 전에 끝났는데 결과 폴더가 생겼다"
    );
    // 아무것도 하지 않는다 — `--yes` 를 준 치료도 모르는 옵션 하나에 멈춘다.
    let o = remedy(
        "ko",
        &[
            "run",
            "--plugin",
            &rule,
            "--yes",
            "--state-dir",
            &lab.state(),
            "--nope",
        ],
    );
    assert_eq!(o.code, 4, "{}", o.text);
    assert!(lab.intact(&target), "모르는 옵션의 치료가 대상을 바꿨다");
    assert!(
        lab.no_quarantine(),
        "모르는 옵션의 치료가 격리물을 만들었다"
    );
}

#[test]
fn second_plugin_is_usage_error() {
    // 1.35.1 까지는 마지막 룰 하나만 조용히 돌았다 — 부른 쪽은 둘 다 돌았다고 읽었다.
    let lab = Lab::new("second_plugin_is_usage_error");
    let target = lab.infected_tree();
    let a = lab.rule_at("a.yaml", "1.0.0");
    let b = lab.rule_at("b.yaml", "1.0.0");
    let o = remedy(
        "ko",
        &[
            "run",
            "--plugin",
            &a,
            "--plugin",
            &b,
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 4, "run: {}", o.text);
    assert!(lab.intact(&target), "--plugin 둘의 run 이 대상을 바꿨다");
    assert!(
        lab.no_quarantine(),
        "--plugin 둘의 run 이 격리물을 만들었다"
    );

    let out = lab.s("out");
    let o = remedy(
        "ko",
        &[
            "scan",
            "--plugin",
            &a,
            "--plugin",
            &b,
            "--out-dir",
            &out,
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 4, "scan: {}", o.text);
    assert!(
        !lab.path("out").exists(),
        "--plugin 둘의 scan 이 결과 폴더를 만들었다"
    );
    assert!(lab.intact(&target));

    // 관리자가 아니어도 4 다 — 고칠 것을 말하는 거절이 권한 문(5)에 가려지지 않는다(고치기 전에는 5 였다). `verify`
    // 도 여기서는 돌린다 — 재평가 예약을 지우는 자리(명령 안)에 닿기 전에 멈춘다.
    for cmd in ["run", "scan", "verify", "resume", "apply"] {
        let o = remedy_as(
            "no",
            "ko",
            &[
                cmd,
                "--plugin",
                &a,
                "--plugin",
                &b,
                "--yes",
                "--state-dir",
                &lab.state(),
            ],
        );
        assert_eq!(o.code, 4, "관리자 아님 · {cmd}: {}", o.text);
    }
    assert!(
        lab.intact(&target),
        "관리자 아닌 --plugin 둘이 대상을 바꿨다"
    );
    assert!(
        lab.no_quarantine(),
        "관리자 아닌 --plugin 둘이 격리물을 만들었다"
    );
}

#[test]
fn missing_rule_is_usage_error() {
    let lab = Lab::new("missing_rule_is_usage_error");
    lab.infected_tree();
    let absent = lab.s("absent/plugin.yaml");
    let out = lab.s("out");
    let o = remedy(
        "ko",
        &[
            "scan",
            "--plugin",
            &absent,
            "--out-dir",
            &out,
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 4, "{}", o.text);
    assert!(
        !lab.path("out").join("scan.json").exists(),
        "검사 전에 끝났는데 결과 파일을 썼다"
    );
}

#[test]
fn newer_min_core_is_usage_error() {
    let lab = Lab::new("newer_min_core_is_usage_error");
    let target = lab.infected_tree();
    let rule = lab.rule_at("plugin.yaml", &next_major());
    let out = lab.s("out");
    let o = remedy(
        "ko",
        &[
            "scan",
            "--plugin",
            &rule,
            "--out-dir",
            &out,
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 4, "scan: {}", o.text);
    assert!(
        !lab.path("out").join("scan.json").exists(),
        "돌지 않는 룰이 결과 파일을 썼다"
    );
    // 돌지 않는다 — `--yes` 를 준 치료도 대상을 바꾸지 않는다.
    let o = remedy(
        "ko",
        &[
            "run",
            "--plugin",
            &rule,
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 4, "run: {}", o.text);
    assert!(lab.intact(&target), "엔진보다 새 룰이 대상을 바꿨다");
}

#[test]
fn data_rule_is_usage_error() {
    // 데이터 룰은 판정 기준만 담고 이 기계를 보지 않는다 — 읽는 자리 셋을 비워 두는 것이 그 꼴이다
    // (`plugins/remedy-net-criteria/plugin.yaml`). 빈 결과를 *깨끗함* 으로 내지 않고 4 로 멈춘다.
    let lab = Lab::new("data_rule_is_usage_error");
    let rule = lab.path("plugin.yaml");
    std::fs::write(
        &rule,
        "schema_version: 1\nid: contract-data\nversion: 1.0.0\nmin_core: '1.12.0'\n\
         platforms: [windows, linux]\nkind: data\nname: { ko: '데이터 룰', en: 'data rule' }\n\
         scan_roots: []\nsubjects: []\ndetect: []\n",
    )
    .expect("룰");
    let out = lab.s("out");
    let o = remedy(
        "ko",
        &[
            "scan",
            "--plugin",
            rule.to_str().unwrap(),
            "--out-dir",
            &out,
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 4, "{}", o.text);
    assert!(
        !lab.path("out").join("scan.json").exists(),
        "데이터 룰이 결과 파일을 썼다"
    );
}

#[test]
fn clean_scan_is_zero_and_writes_result_files() {
    let lab = Lab::new("clean_scan_is_zero_and_writes_result_files");
    lab.clean_tree();
    let rule = lab.rule();
    let out = lab.s("out");
    let o = remedy(
        "ko",
        &[
            "scan",
            "--plugin",
            &rule,
            "--out-dir",
            &out,
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 0, "{}", o.text);

    let files = contract_rows("files");
    assert!(!files.is_empty(), "files 블록에 몸 줄이 없다");
    let mut run_ids = Vec::new();
    for row in &files {
        let (name, kind) = (&row[0], &row[1]);
        let p = lab.path("out").join(name);
        assert!(p.is_file(), "{name} 가 생기지 않았다\n{}", o.text);
        let v = json(&p);
        assert_eq!(v["kind"].as_str(), Some(kind.as_str()), "{name} 의 kind");
        assert_eq!(
            v["core"]["version"].as_str(),
            Some(VERSION),
            "{name} 의 core.version"
        );
        run_ids.push((name.clone(), run_id_of(&p)));
    }
    // 한 번의 검사가 쓴 파일이다 — 봉투의 회차 번호가 같다(계획 · 검사가 수집의 run_id 를 그대로 잇는다).
    let first = &run_ids[0].1;
    for (name, id) in &run_ids {
        assert_eq!(id, first, "{name} 의 run_id 가 {} 과 다르다", run_ids[0].0);
    }
}

#[test]
fn found_off_terminal_without_yes_is_two_and_changes_nothing() {
    let lab = Lab::new("found_off_terminal_without_yes_is_two_and_changes_nothing");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let o = remedy(
        "ko",
        &["run", "--plugin", &rule, "--state-dir", &lab.state()],
    );
    assert_eq!(o.code, 2, "{}", o.text);
    assert!(lab.intact(&target), "승인 없이 대상이 바뀌었다\n{}", o.text);
    assert!(
        lab.no_quarantine(),
        "승인 없이 격리물을 만들었다\n{}",
        o.text
    );
}

#[test]
fn dry_run_is_two_and_changes_nothing() {
    // 둘 다 주면 덜 위험한 쪽이 이긴다 — `--yes` 가 있어도 바꾸지 않는다.
    let lab = Lab::new("dry_run_is_two_and_changes_nothing");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let o = remedy(
        "ko",
        &[
            "run",
            "--plugin",
            &rule,
            "--dry-run",
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 2, "{}", o.text);
    assert!(
        lab.intact(&target),
        "--dry-run 이 대상을 바꿨다\n{}",
        o.text
    );
    assert!(
        lab.no_quarantine(),
        "--dry-run 이 격리물을 만들었다\n{}",
        o.text
    );
}

#[test]
fn remediation_is_one_and_events_end_with_finished() {
    let lab = Lab::new("remediation_is_one_and_events_end_with_finished");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let out = lab.s("out");
    let events = lab.s("events.ndjson");
    let o = remedy(
        "ko",
        &[
            "run",
            "--plugin",
            &rule,
            "--yes",
            "--out-dir",
            &out,
            "--events",
            &events,
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 1, "{}", o.text);
    assert!(!target.exists(), "치료했는데 대상이 남았다\n{}", o.text);

    let text = std::fs::read_to_string(&events).expect("이벤트 파일");
    let lines: Vec<serde_json::Value> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("NDJSON 이 아니다: {l}: {e}")))
        .collect();
    let (first, last) = match (lines.first(), lines.last()) {
        (Some(f), Some(l)) => (f, l),
        _ => panic!("이벤트 줄이 없다\n{}", o.text),
    };
    assert_eq!(first["event"], "started", "첫 줄: {text}");
    assert_eq!(last["event"], "finished", "끝 줄: {text}");
    assert!(
        last["done"].as_u64().is_some_and(|n| n >= 1),
        "수행한 수: {text}"
    );
    assert_eq!(last["failed"].as_u64(), Some(0), "실패한 수: {text}");
    // `run_id` 를 받는 두 자리(문서 §2) — 같은 회차면 같은 값이다.
    let plan_run = run_id_of(&lab.path("out").join("plan.json"));
    assert_eq!(
        first["run_id"].as_str(),
        Some(plan_run.as_str()),
        "started.run_id 와 plan.json 의 run_id 가 다르다: {text}"
    );
}

#[test]
fn verify_after_remediation_is_zero() {
    let lab = Lab::new("verify_after_remediation_is_zero");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let run_id = lab.treat(&rule, &target);
    let o = remedy(
        "ko",
        &[
            "verify",
            "--run",
            &run_id,
            "--plugin",
            &rule,
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 0, "{}", o.text);
}

#[test]
fn restore_without_yes_is_two_and_writes_nothing() {
    // 미리 보기는 `--yes` 없이 부르는 것이다 — 터미널이든 아니든 목록만 보이고 2 다.
    let lab = Lab::new("restore_without_yes_is_two_and_writes_nothing");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let run_id = lab.treat(&rule, &target);
    let o = remedy(
        "ko",
        &["restore", "--run", &run_id, "--state-dir", &lab.state()],
    );
    assert_eq!(o.code, 2, "{}", o.text);
    assert!(!target.exists(), "--yes 없이 되돌렸다\n{}", o.text);
}

#[test]
fn restore_with_yes_is_zero_and_puts_back() {
    let lab = Lab::new("restore_with_yes_is_zero_and_puts_back");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let run_id = lab.treat(&rule, &target);
    let o = remedy(
        "ko",
        &[
            "restore",
            "--run",
            &run_id,
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 0, "{}", o.text);
    assert!(
        lab.intact(&target),
        "치료 전 바이트로 돌아오지 않았다\n{}",
        o.text
    );
}

#[test]
fn restore_rejects_dry_run() {
    // 1.35.1 까지는 `--dry-run` 을 읽지 않고 지나가 `--yes` 와 함께 주면 실제로 되돌렸다(종료 0 · 대상이 돌아옴).
    let lab = Lab::new("restore_rejects_dry_run");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let run_id = lab.treat(&rule, &target);
    let o = remedy(
        "ko",
        &[
            "restore",
            "--run",
            &run_id,
            "--dry-run",
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 4, "{}", o.text);
    assert!(
        !target.exists(),
        "--dry-run 의 restore 가 되돌렸다\n{}",
        o.text
    );
}

#[test]
fn restore_unknown_run_is_usage_error() {
    // 되돌릴 회차가 있는 상태 폴더에서 없는 번호를 준다 — 다른 회차로 대신 되돌리지 않는다.
    let lab = Lab::new("restore_unknown_run_is_usage_error");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let run_id = lab.treat(&rule, &target);
    let unknown = format!("{run_id}-absent");
    let o = remedy(
        "ko",
        &[
            "restore",
            "--run",
            &unknown,
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 4, "{}", o.text);
    assert!(
        !target.exists(),
        "없는 회차의 restore 가 되돌렸다\n{}",
        o.text
    );
}
