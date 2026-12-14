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
        self.treat_into(rule, target, "treat-out")
    }

    /// [`Lab::treat`] 의 결과 폴더(`out`)를 고른다 — 회차마다 계획 파일을 따로 남긴다.
    fn treat_into(&self, rule: &str, target: &Path, out: &str) -> String {
        let out_dir = self.s(out);
        let o = remedy(
            "ko",
            &[
                "run",
                "--plugin",
                rule,
                "--yes",
                "--out-dir",
                &out_dir,
                "--state-dir",
                &self.state(),
            ],
        );
        assert_eq!(o.code, 1, "치료가 서지 않았다\n{}", o.text);
        assert!(!target.exists(), "치료했는데 대상이 남았다\n{}", o.text);
        run_id_of(&self.path(out).join("plan.json"))
    }

    /// 그 회차의 저널을 마지막 `backup` 줄까지만 남긴다 — 백업을 마치고 파괴를 적기 전에 멈춘 회차다(저널 꼴은
    /// 계약 밖이라 이 시험이 회차를 만드는 수단으로만 쓴다).
    fn stop_before_destroying(&self, run_id: &str) {
        let p = self
            .path("state")
            .join("journal")
            .join(format!("{run_id}.jsonl"));
        let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        let lines: Vec<&str> = text.lines().collect();
        let last = lines
            .iter()
            .rposition(|l| l.contains(r#""rec":"backup""#))
            .unwrap_or_else(|| panic!("백업 줄이 없다: {text}"));
        std::fs::write(&p, lines[..=last].join("\n") + "\n").expect("저널");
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

#[test]
fn restored_unfinished_run_is_not_resumed() {
    // 끝나지 않은 회차를 되돌린 뒤 이어받으면 되돌린 대상을 다시 지운다 — 1.36.0 까지 `resume --run` 이 그렇게 1 을
    // 냈다. 끝나지 않은 회차 셋을 만든다(백업을 마치고 파괴를 적기 전에 멈춘 꼴): X 는 되돌리고, Z 는 대조(같은
    // 호출 꼴이 되돌리지 않은 회차는 잇는다), Y 는 인자 없는 resume 이 이을 회차다. 모든 호출에 --plugin 을 준다 —
    // 읽기 상한을 세우지 못한 5 가 이 시험의 5 를 대신하지 않게.
    let lab = Lab::new("restored_unfinished_run_is_not_resumed");
    let rule = lab.rule();
    let state = lab.state();
    let x_target = lab.infected_tree();
    let x = lab.treat_into(&rule, &x_target, "out-x");
    lab.stop_before_destroying(&x);
    let app = lab.path("tree").join("app");
    let (y_target, z_target) = (app.join("y.evil"), app.join("z.evil"));
    std::fs::write(&y_target, BODY).expect("Y 대상");
    let y = lab.treat_into(&rule, &y_target, "out-y");
    lab.stop_before_destroying(&y);
    std::fs::write(&z_target, BODY).expect("Z 대상");
    let z = lab.treat_into(&rule, &z_target, "out-z");
    lab.stop_before_destroying(&z);
    // Y · Z 는 아직 지우지 않은 상태로 둔다.
    std::fs::write(&y_target, BODY).expect("Y 대상");
    std::fs::write(&z_target, BODY).expect("Z 대상");

    let o = remedy(
        "ko",
        &["restore", "--run", &x, "--yes", "--state-dir", &state],
    );
    assert_eq!(o.code, 0, "restore: {}", o.text);
    assert!(lab.intact(&x_target), "되돌리지 않았다\n{}", o.text);
    let x_journal = lab.path("state").join("journal").join(format!("{x}.jsonl"));
    let closed = std::fs::read(&x_journal).expect("X 저널");

    // 되돌린 회차를 이름으로 이어받지 않는다.
    let o = remedy(
        "ko",
        &[
            "resume",
            "--run",
            &x,
            "--yes",
            "--plugin",
            &rule,
            "--state-dir",
            &state,
        ],
    );
    assert_eq!(o.code, 5, "resume --run: {}", o.text);
    assert!(
        lab.intact(&x_target),
        "resume --run 이 되돌린 대상을 바꿨다\n{}",
        o.text
    );
    assert_eq!(
        std::fs::read(&x_journal).expect("X 저널"),
        closed,
        "resume --run 이 되돌린 회차의 저널에 썼다\n{}",
        o.text
    );

    // 같은 계획으로도 잇지 않는다.
    let out_x = lab.s("out-x/plan.json");
    let o = remedy(
        "ko",
        &[
            "apply",
            "--plan",
            &out_x,
            "--yes",
            "--plugin",
            &rule,
            "--state-dir",
            &state,
        ],
    );
    assert_eq!(o.code, 5, "apply --plan: {}", o.text);
    assert!(
        lab.intact(&x_target),
        "apply --plan 이 되돌린 대상을 바꿨다\n{}",
        o.text
    );
    assert_eq!(
        std::fs::read(&x_journal).expect("X 저널"),
        closed,
        "apply --plan 이 되돌린 회차의 저널에 썼다\n{}",
        o.text
    );

    // 대조 — 같은 호출 꼴이 되돌리지 않은 회차는 잇는다. 앞의 5 는 '다른 계획' 거절이 아니다.
    let out_z = lab.s("out-z/plan.json");
    let o = remedy(
        "ko",
        &[
            "apply",
            "--plan",
            &out_z,
            "--yes",
            "--plugin",
            &rule,
            "--state-dir",
            &state,
        ],
    );
    assert_eq!(o.code, 1, "대조 apply --plan: {}", o.text);
    assert!(!z_target.exists(), "대조 회차를 잇지 않았다\n{}", o.text);

    // 인자 없는 resume 은 되돌린 회차를 건너뛰고 남은 회차를 잇는다.
    let o = remedy(
        "ko",
        &["resume", "--yes", "--plugin", &rule, "--state-dir", &state],
    );
    assert_eq!(o.code, 1, "resume: {}", o.text);
    assert!(!y_target.exists(), "남은 회차를 잇지 않았다\n{}", o.text);
    assert!(
        lab.intact(&x_target),
        "resume 이 되돌린 대상을 바꿨다\n{}",
        o.text
    );
    assert_eq!(
        std::fs::read(&x_journal).expect("X 저널"),
        closed,
        "resume 이 되돌린 회차의 저널에 썼다\n{}",
        o.text
    );
}

// ─────────────────────────────────────── 실행 전 다시 검사의 읽기 상한
//
// `apply --plan` · `resume` 은 파괴 전에 대상이 읽기 상한(`scan_roots`) 안인지 다시 잰다. 상한은 `--plugin` 룰 →
// 계획에 실린 값 차례로 서고(`resume` 은 저장된 계획이 앞선다), 둘 다 없으면 파일 대상은 5 다. 1.36.0 까지는 상한을
// 세우지 못하면 대조를 건너뛰어 상한 밖 파일을 격리했다(종료 1).

impl Lab {
    /// 룰의 읽기 상한(`tree`) 밖에 둔 파일 — 룰이 찾는 모양(`.evil`)이지만 검사가 본 적 없는 자리다.
    fn outside_victim(&self) -> PathBuf {
        let dir = self.path("outside");
        std::fs::create_dir_all(&dir).expect("상한 밖 폴더");
        let p = dir.join("victim.evil");
        std::fs::write(&p, BODY).expect("상한 밖 파일");
        p
    }

    /// 감염된 트리를 검사해(`scan --out-dir out` · 2) 계획을 짓고 그 계획 파일의 경로를 돌려준다.
    fn scanned_plan(&self, rule: &str) -> PathBuf {
        let out = self.s("out");
        let o = remedy(
            "ko",
            &[
                "scan",
                "--plugin",
                rule,
                "--out-dir",
                &out,
                "--state-dir",
                &self.state(),
            ],
        );
        assert_eq!(o.code, 2, "검사가 찾지 못했다\n{}", o.text);
        self.path("out").join("plan.json")
    }

    /// 계획의 첫 동작 대상만 `target` 으로 바꿔 `file` 에 쓴다 — 계획 파일을 고친 꼴이다. `ceiling` 이 거짓이면
    /// 계획에 실린 읽기 상한 칸(`scan_roots`)도 지운다 — 그 칸이 없던 엔진(1.36.0 이하)이 지은 계획 · 손 계획의 꼴이다.
    fn retarget(&self, plan: &Path, target: &Path, ceiling: bool, file: &str) -> String {
        let mut v = json(plan);
        assert!(
            v["scan_roots"].as_array().is_some_and(|r| !r.is_empty()),
            "계획에 읽기 상한 칸이 없다: {v}"
        );
        v["actions"][0]["target"] = serde_json::json!(target.to_string_lossy());
        if !ceiling {
            v.as_object_mut().expect("봉투").remove("scan_roots");
        }
        let p = self.path(file);
        std::fs::write(&p, serde_json::to_vec_pretty(&v).expect("계획")).expect("계획");
        p.to_string_lossy().to_string()
    }

    /// 상태 폴더에 회차의 흔적(격리소 · 저널 · 잠금)이 하나도 없다.
    fn nothing_written(&self) -> bool {
        ["quarantine", "journal", "remedy.lock"]
            .iter()
            .all(|rel| !self.path("state").join(rel).exists())
    }
}

#[test]
fn apply_outside_read_ceiling_is_five_and_changes_nothing() {
    // 대상만 상한 밖으로 고친 계획 — 계획에 실린 상한(`tree`)으로 잰다. `--plugin` 은 주지 않는다.
    let lab = Lab::new("apply_outside_read_ceiling_is_five_and_changes_nothing");
    let payload = lab.infected_tree();
    let victim = lab.outside_victim();
    let rule = lab.rule();
    let plan = lab.scanned_plan(&rule);
    let tampered = lab.retarget(&plan, &victim, true, "tampered.json");
    let o = remedy(
        "ko",
        &[
            "apply",
            "--plan",
            &tampered,
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 5, "{}", o.text);
    assert!(lab.intact(&victim), "상한 밖 파일을 바꿨다\n{}", o.text);
    assert!(lab.intact(&payload), "다른 대상을 바꿨다\n{}", o.text);
    assert!(lab.nothing_written(), "상태 폴더에 썼다\n{}", o.text);

    // `..` 성분으로 상한 밖을 가리키는 대상도 같다 — 글자로는 상한(`tree`) 안이지만 운영체제는 밖(`outside`)을 연다.
    let sep = std::path::MAIN_SEPARATOR;
    let climbing = format!("{}{sep}..{sep}outside{sep}victim.evil", lab.s("tree"));
    let climbing = lab.retarget(&plan, Path::new(&climbing), true, "climbing.json");
    let o = remedy(
        "ko",
        &[
            "apply",
            "--plan",
            &climbing,
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 5, "{}", o.text);
    assert!(
        lab.intact(&victim),
        "'..' 로 상한 밖 파일을 바꿨다\n{}",
        o.text
    );
    assert!(lab.nothing_written(), "상태 폴더에 썼다\n{}", o.text);
}

#[test]
fn apply_without_read_ceiling_is_five_and_changes_nothing() {
    // 계획에 상한 칸이 없고 `--plugin` 도 없다 — 상한을 세우지 못하면 파일 대상은 받지 않는다.
    let lab = Lab::new("apply_without_read_ceiling_is_five_and_changes_nothing");
    let payload = lab.infected_tree();
    let victim = lab.outside_victim();
    let rule = lab.rule();
    let plan = lab.scanned_plan(&rule);
    let bare = lab.retarget(&plan, &victim, false, "bare.json");
    let o = remedy(
        "ko",
        &[
            "apply",
            "--plan",
            &bare,
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 5, "{}", o.text);
    assert!(lab.intact(&victim), "상한 밖 파일을 바꿨다\n{}", o.text);
    assert!(lab.intact(&payload), "다른 대상을 바꿨다\n{}", o.text);
    assert!(lab.nothing_written(), "상태 폴더에 썼다\n{}", o.text);
}

#[test]
fn apply_with_unopenable_plugin_is_four_and_changes_nothing() {
    // 준 `--plugin` 을 열지 못하면 그 룰을 `scan` 에 줬을 때와 같은 4 다(`missing_rule_is_usage_error`) — 계획 칸으로
    // 대신 재지 않는다. 배포본의 서명 갈래(5)는 개발 빌드라 재지 않는다.
    let lab = Lab::new("apply_with_unopenable_plugin_is_four_and_changes_nothing");
    let payload = lab.infected_tree();
    let victim = lab.outside_victim();
    let rule = lab.rule();
    let plan = lab.scanned_plan(&rule);
    let tampered = lab.retarget(&plan, &victim, true, "tampered.json");
    let absent = lab.s("absent/plugin.yaml");
    let o = remedy(
        "ko",
        &[
            "apply",
            "--plan",
            &tampered,
            "--plugin",
            &absent,
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 4, "{}", o.text);
    assert!(lab.intact(&victim), "상한 밖 파일을 바꿨다\n{}", o.text);
    assert!(lab.intact(&payload), "다른 대상을 바꿨다\n{}", o.text);
    assert!(lab.nothing_written(), "상태 폴더에 썼다\n{}", o.text);
}

#[test]
fn resume_without_read_ceiling_is_five_and_changes_nothing() {
    // 저장된 계획에 상한 칸이 없고(그 칸이 없던 엔진이 남긴 회차 · 손 계획) `--plugin` 도 없다. 저널이 없어 처음
    // 회차로 이어받는 자리다.
    let lab = Lab::new("resume_without_read_ceiling_is_five_and_changes_nothing");
    let victim = lab.outside_victim();
    let saved = lab.path("state").join("plan");
    std::fs::create_dir_all(&saved).expect("저장 계획 폴더");
    let plan = serde_json::json!({
        "schema_version": 1, "kind": "remedy.plan", "run_id": "run-ceiling",
        "created": "2026-12-14T00:00:00Z",
        "host": { "hostname": "h", "os": std::env::consts::OS, "version": "1", "arch": "amd64" },
        "core": { "version": VERSION, "build": "contract" }, "plugins": [],
        "actions": [{
            "seq": 1, "op": "file.quarantine_only", "target": victim.to_string_lossy(),
            "because": ["junk#0"], "reversible": true, "risk": "low"
        }],
        "verdicts": ["junk"]
    });
    std::fs::write(
        saved.join("run-ceiling.json"),
        serde_json::to_vec_pretty(&plan).expect("계획"),
    )
    .expect("저장 계획");
    let o = remedy(
        "ko",
        &[
            "resume",
            "--run",
            "run-ceiling",
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 5, "{}", o.text);
    assert!(lab.intact(&victim), "대상을 바꿨다\n{}", o.text);
    assert!(lab.nothing_written(), "상태 폴더에 썼다\n{}", o.text);
}

#[test]
fn scanned_plan_applies_without_plugin() {
    // 문서 꼴 `apply --plan <plan.json>` — 이 엔진이 지은 계획은 읽기 상한을 싣고 있어 `--plugin` 없이도 치료한다.
    let lab = Lab::new("scanned_plan_applies_without_plugin");
    let payload = lab.infected_tree();
    let rule = lab.rule();
    let plan = lab.scanned_plan(&rule);
    let v = json(&plan);
    assert!(
        v["scan_roots"].as_array().is_some_and(|r| !r.is_empty()),
        "계획에 읽기 상한 칸이 없다: {v}"
    );
    let plan = plan.to_string_lossy().to_string();
    let o = remedy(
        "ko",
        &[
            "apply",
            "--plan",
            &plan,
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 1, "{}", o.text);
    assert!(!payload.exists(), "치료했는데 대상이 남았다\n{}", o.text);
}

#[test]
fn apply_takes_the_rule_ceiling_before_the_plan_ceiling() {
    // `apply` 의 읽기 상한은 `--plugin` 룰이 계획 칸보다 앞선다.
    let lab = Lab::new("apply_takes_the_rule_ceiling_before_the_plan_ceiling");
    let payload = lab.infected_tree();
    let victim = lab.outside_victim();
    let rule = lab.rule();
    let plan = lab.scanned_plan(&rule);

    // (1) 계획 칸이 상한 밖(`outside`)까지 넓어도 룰의 상한(`tree`)으로 재 5 다 — 계획 칸이 앞서면 상한 밖 파일을 바꾼다.
    // 아무것도 쓰지 않으므로 (2) 가 같은 회차를 처음부터 잇는다.
    let mut wide = json(&plan);
    wide["actions"][0]["target"] = serde_json::json!(victim.to_string_lossy());
    wide["scan_roots"] = serde_json::json!([lab.s("tree"), lab.s("outside")]);
    let wide_path = lab.path("wide.json");
    std::fs::write(&wide_path, serde_json::to_vec_pretty(&wide).expect("계획")).expect("계획");
    let o = remedy(
        "ko",
        &[
            "apply",
            "--plan",
            &wide_path.to_string_lossy(),
            "--plugin",
            &rule,
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 5, "{}", o.text);
    assert!(o.text.contains("읽기 상한 밖"), "{}", o.text);
    assert!(lab.intact(&victim), "상한 밖 파일을 바꿨다\n{}", o.text);
    assert!(lab.nothing_written(), "상태 폴더에 썼다\n{}", o.text);

    // (2) 칸이 없는 계획(1.36.0 이하가 지은 계획 · 손 계획)도 그 계획을 지은 룰을 주면 치료한다 — 거절 문장이 권하는 길이다.
    let old = lab.retarget(&plan, &payload, false, "old.json");
    let o = remedy(
        "ko",
        &[
            "apply",
            "--plan",
            &old,
            "--plugin",
            &rule,
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 1, "{}", o.text);
    assert!(!payload.exists(), "치료했는데 대상이 남았다\n{}", o.text);
}

#[test]
fn resume_takes_the_saved_plan_ceiling_before_the_rule() {
    // `resume` 의 읽기 상한은 저장된 계획 칸이 `--plugin` 룰보다 앞선다(저널이 없어 처음 회차로 잇는 자리).
    let lab = Lab::new("resume_takes_the_saved_plan_ceiling_before_the_rule");
    let payload = lab.infected_tree();
    let rule = lab.rule();
    let saved = lab.path("state").join("plan");
    std::fs::create_dir_all(&saved).expect("저장 계획 폴더");
    let save = |run: &str, roots: Option<serde_json::Value>| {
        let mut plan = serde_json::json!({
            "schema_version": 1, "kind": "remedy.plan", "run_id": run,
            "created": "2026-12-14T00:00:00Z",
            "host": { "hostname": "h", "os": std::env::consts::OS, "version": "1", "arch": "amd64" },
            "core": { "version": VERSION, "build": "contract" }, "plugins": [],
            "actions": [{
                "seq": 1, "op": "file.quarantine_only", "target": payload.to_string_lossy(),
                "because": ["junk#0"], "reversible": true, "risk": "low"
            }],
            "verdicts": ["junk"]
        });
        if let Some(r) = roots {
            plan["scan_roots"] = r;
        }
        std::fs::write(
            saved.join(format!("{run}.json")),
            serde_json::to_vec_pretty(&plan).expect("계획"),
        )
        .expect("저장 계획");
    };
    let resume = |run: &str| {
        remedy(
            "ko",
            &[
                "resume",
                "--run",
                run,
                "--plugin",
                &rule,
                "--yes",
                "--state-dir",
                &lab.state(),
            ],
        )
    };

    // (1) 저장된 계획 칸(`outside`)이 대상을 품지 않는다 — 룰의 상한(`tree`)은 품지만 저장된 칸이 앞서 5 다.
    save("run-narrow", Some(serde_json::json!([lab.s("outside")])));
    let o = resume("run-narrow");
    assert_eq!(o.code, 5, "{}", o.text);
    assert!(o.text.contains("읽기 상한 밖"), "{}", o.text);
    assert!(lab.intact(&payload), "대상을 바꿨다\n{}", o.text);
    assert!(lab.nothing_written(), "상태 폴더에 썼다\n{}", o.text);

    // (2) 저장된 계획에 칸이 없으면(그 칸이 없던 엔진이 남긴 회차) `--plugin` 룰로 편 상한으로 잇는다 — 거절 문장이 권하는 길이다.
    save("run-old", None);
    let o = resume("run-old");
    assert_eq!(o.code, 1, "{}", o.text);
    assert!(!payload.exists(), "이었는데 대상이 남았다\n{}", o.text);
}

#[test]
fn unattended_certificate_removal_is_five_and_changes_nothing() {
    // 손 계획 — 신뢰 루트 인증서 제거(`cert_store.remove`) 하나이고, 사람이 볼 메모(`user_impact`)는 없다(Op 으로 가르므로
    // 고친 계획도 걸린다). 대상은 이 폴더 안의 없는 파일이다 — 이 기계의 신뢰 저장소를 건드리지 않는다. 고치기 전 엔진도
    // 없는 대상의 백업이 실패해 5 로 끝날 수 있으므로, 이벤트 파일을 열기 전에 멈췄는지(이벤트 파일 · 저널 · 저장 계획 ·
    // 봉인 키 · 격리소 없음)를 함께 본다.
    let lab = Lab::new("unattended_certificate_removal_is_five_and_changes_nothing");
    let plan = serde_json::json!({
        "schema_version": 1, "kind": "remedy.plan", "run_id": "run-cert",
        "created": "2026-12-14T00:00:00Z",
        "host": { "hostname": "h", "os": std::env::consts::OS, "version": "1", "arch": "amd64" },
        "core": { "version": VERSION, "build": "contract" }, "plugins": [],
        "actions": [{
            "seq": 1, "op": "cert_store.remove", "target": lab.s("absent.crt"),
            "because": ["cert#0"], "reversible": true, "risk": "high"
        }],
        "verdicts": ["cert"]
    });
    let bytes = serde_json::to_vec_pretty(&plan).expect("계획");
    std::fs::write(lab.path("plan.json"), &bytes).expect("계획");
    let state = lab.path("state");

    let events = lab.s("ev-apply.ndjson");
    let o = remedy(
        "ko",
        &[
            "apply",
            "--plan",
            &lab.s("plan.json"),
            "--yes",
            "--events",
            &events,
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 5, "{}", o.text);
    assert!(
        !Path::new(&events).exists(),
        "이벤트 파일을 열었다\n{}",
        o.text
    );
    assert!(lab.nothing_written(), "상태 폴더에 썼다\n{}", o.text);
    for rel in ["plan", "machine.key"] {
        assert!(!state.join(rel).exists(), "{rel} 를 남겼다\n{}", o.text);
    }

    // 같은 계획이 저장 계획 자리에 있으면 `resume --yes` 도 같다 — 저널이 없어 처음 회차로 이어받는 자리라, 막지 않으면
    // 계획 파일 하나를 옮겨 `apply --yes` 의 거절을 비켜 간다.
    let saved = state.join("plan").join("run-cert.json");
    std::fs::create_dir_all(state.join("plan")).expect("저장 계획 폴더");
    std::fs::write(&saved, &bytes).expect("저장 계획");
    let events = lab.s("ev-resume.ndjson");
    let o = remedy(
        "ko",
        &[
            "resume",
            "--run",
            "run-cert",
            "--yes",
            "--events",
            &events,
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 5, "{}", o.text);
    assert!(
        !Path::new(&events).exists(),
        "이벤트 파일을 열었다\n{}",
        o.text
    );
    assert!(lab.nothing_written(), "상태 폴더에 썼다\n{}", o.text);
    assert!(
        !state.join("machine.key").exists(),
        "봉인 키를 남겼다\n{}",
        o.text
    );
    assert_eq!(
        std::fs::read(&saved).expect("저장 계획"),
        bytes,
        "저장 계획이 바뀌었다\n{}",
        o.text
    );
}
