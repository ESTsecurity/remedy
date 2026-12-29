//! 연동 계약(`docs/연동-계약.md`)의 동작 시험 — 약속마다 실제 실행 파일로 시나리오를 돈다.
//!
//! **다른 프로그램이 remedy 를 부를 때 기대는 것은 종료 코드 · 결과 파일 · `--events` 줄이다.** 내부 함수를 부르면
//! 인자 해석과 명령의 갈림길을 지나지 않으므로, 부르는 쪽이 겪는 길을 그대로 지나도록 바이너리를 띄운다.
//!
//! - 시험 이름은 문서 `contract:tests` 블록의 둘째 칸과 같아야 한다 — `cargo xtask contract` 가 양방향으로 댄다.
//! - 시험마다 자기 임시 폴더(이름에 시험 이름)를 쓰고, 상태 폴더는 늘 `--state-dir` 로 그 안에 둔다 — 이 기계의 기본
//!   상태 폴더(`%PROGRAMDATA%\remedy` · `/var/lib/remedy`)를 건드리지 않는다.
//! - 표준 입력은 늘 닫힌 채(터미널 아님)로 띄운다 — 무인 호출이 겪는 자리다.
//! - 공개키 없이 지은 개발 빌드로 돈다 — 박힌 앵커로 확인하는 서명 갈래(5)는 재지 않는다(문서 §8). 시험이 만든 키쌍의
//!   공개키를 `plugin verify` · 폐기 목록에는 `--public-key` 로(앵커 없는 개발 빌드가 받는다), `remedy-net` 폴더에는 개발
//!   빌드 전용 `REMEDY_NET_ANCHOR` 로 준다.
//! - 치료하는 시험은 임시 폴더의 파일 하나를 격리한다. 그 폴더는 보호 경로가 아니고, Windows · 리눅스 모두 같은 길로
//!   돈다(`restore_list.rs` · `apply.rs` 와 같다) — 그래서 OS 로 가린 시험이 없다.

use std::ffi::OsString;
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
    remedy_env(&[("REMEDY_ELEVATION", elevation)], lang, args)
}

/// [`remedy`] 에 개발 빌드 전용 시험 자리를 준다 — `env` 는 (이름, 값) 짝이다. `REMEDY_ELEVATION` 을 주지 않으면 이
/// 기계의 실제 권한으로 잰다. `REMEDY_TEST_CLEAR_MARK=<파일>` 이면 판정을 낸 `verify` 가 이 기계의 재부팅 뒤 재평가
/// 예약 대신 그 파일을 쓰고, `REMEDY_TEST_ANCHORED=yes` 이면 엔진이 앵커 박힌 빌드처럼 `--public-key` 를 판단한다.
fn remedy_env(env: &[(&str, &str)], lang: &str, args: &[&str]) -> Out {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    remedy_os(env, lang, &args)
}

/// [`remedy_env`] 와 같되 인자가 UTF-8 이 아니어도 된다.
fn remedy_os(env: &[(&str, &str)], lang: &str, args: &[OsString]) -> Out {
    remedy_exe(Path::new(EXE), env, lang, args)
}

/// [`remedy_os`] 와 같되 `exe` 를 띄운다 — 실행 파일 옆의 자리(`remedy-net`)를 시험이 꾸밀 때 그 사본이다.
fn remedy_exe(exe: &Path, env: &[(&str, &str)], lang: &str, args: &[OsString]) -> Out {
    let o = Command::new(exe)
        .args(args)
        .envs(env.iter().copied())
        .env("REMEDY_LANG", lang)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("{} 실행 실패: {e}", exe.display()));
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

    /// [`Lab::rule`] 과 같되 `platforms` 만 `platforms`(YAML 목록 글 — 예 `[linux]` · `[]`)로 바꾼 룰을 `file` 에 쓴다.
    fn rule_on(&self, file: &str, platforms: &str) -> String {
        let p = self.rule_at(file, "1.0.0");
        let text = std::fs::read_to_string(&p).expect("룰");
        let changed = text.replace(
            "platforms: [windows, linux]",
            &format!("platforms: {platforms}"),
        );
        assert_ne!(changed, text, "platforms 줄을 바꾸지 못했다");
        std::fs::write(&p, changed).expect("룰");
        p
    }

    /// `verify` 가 이 기계의 재부팅 뒤 재평가 예약 대신 쓸 표지 파일 — 시험이 주는 `REMEDY_TEST_CLEAR_MARK` 의 값이다.
    fn clear_mark(&self) -> PathBuf {
        self.path("cleared")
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
    // 멈추므로 상태 폴더를 주지 않아도 이 기계의 기본 상태 폴더에 닿지 않는다. `verify` 도 판정 전에 멈추므로 재부팅
    // 뒤 재평가 예약을 지우지 않는다(1.37.0 까지는 해석 전에 지워 이 시험에서 뺐다) — 그래도 이 기계의 예약에 닿지
    // 않게 표지 자리를 준다.
    //
    // 뺀 하나 — `--version` 은 옵션을 읽지 않는다(`version_line_carries_engine_version` 이 본다).
    const SKIP: &[&str] = &["--version"];
    let lab = Lab::new("documented_commands_are_recognized");
    let mark = lab.clear_mark().to_string_lossy().to_string();
    let env = [
        ("REMEDY_ELEVATION", "yes"),
        ("REMEDY_TEST_CLEAR_MARK", mark.as_str()),
    ];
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
        let o = remedy_env(&env, "en", &words);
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
    // 도 여기서 돌린다 — 판정 전에 멈추므로 재평가 예약을 지우지 않는다.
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
fn second_value_option_is_usage_error() {
    // 1.37.0 까지는 --plugin 밖의 값 옵션을 두 번 주면 마지막 값이 조용히 갔다 — 둘째 상태 폴더에 치료하고(1), 둘째
    // 결과 폴더에 쓰고(2), 같은 회차를 되돌렸다(0).
    let lab = Lab::new("second_value_option_is_usage_error");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let (s1, s2) = (lab.s("state-1"), lab.s("state-2"));
    let o = remedy(
        "ko",
        &[
            "run",
            "--plugin",
            &rule,
            "--yes",
            "--state-dir",
            &s1,
            "--state-dir",
            &s2,
        ],
    );
    assert_eq!(o.code, 4, "run --state-dir 둘: {}", o.text);
    assert!(
        lab.intact(&target),
        "--state-dir 둘의 run 이 대상을 바꿨다\n{}",
        o.text
    );
    for s in ["state-1", "state-2"] {
        assert!(
            !lab.path(s).join("quarantine").exists(),
            "--state-dir 둘의 run 이 {s} 에 격리소를 만들었다\n{}",
            o.text
        );
    }

    let (o1, o2) = (lab.s("out-1"), lab.s("out-2"));
    let o = remedy(
        "ko",
        &[
            "scan",
            "--plugin",
            &rule,
            "--out-dir",
            &o1,
            "--out-dir",
            &o2,
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 4, "scan --out-dir 둘: {}", o.text);
    for d in ["out-1", "out-2"] {
        assert!(
            !lab.path(d).exists(),
            "--out-dir 둘의 scan 이 {d} 를 만들었다\n{}",
            o.text
        );
    }

    // 대조 — 스위치는 두 번 주어도 받는다(있는지만 본다). 앞의 4 가 룰 · 대상 탓이 아님도 함께 보인다.
    let o = remedy(
        "ko",
        &[
            "run",
            "--plugin",
            &rule,
            "--dry-run",
            "--dry-run",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 2, "--dry-run 둘: {}", o.text);
    assert!(
        lab.intact(&target),
        "--dry-run 둘이 대상을 바꿨다\n{}",
        o.text
    );
    assert!(
        lab.no_quarantine(),
        "--dry-run 둘이 격리물을 만들었다\n{}",
        o.text
    );

    // 같은 값을 두 번 줘도 거절한다 — 치료한 회차를 되돌리지 않는다.
    let run_id = lab.treat(&rule, &target);
    let o = remedy(
        "ko",
        &[
            "restore",
            "--run",
            &run_id,
            "--run",
            &run_id,
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 4, "restore --run 둘: {}", o.text);
    assert!(
        !target.exists(),
        "--run 둘의 restore 가 되돌렸다\n{}",
        o.text
    );
}

#[test]
fn public_key_on_an_anchored_build_is_usage_error() {
    // 앵커가 박힌 빌드(공식 배포본)는 신뢰 뿌리가 하나다 — `scan` · `run` · `verify` · `plan` 에 준 `--public-key` 는
    // 아무것도 시작하지 않고 4 다(관리자가 아니어도). 1.37.0 까지는 그 키로 상태 폴더의 폐기 · 허용 목록을 확인해, 자기
    // 키로 서명한 허용 목록이 그 키와 함께 면제로 통했다. 시험 빌드에는 앵커가 없어 그 판단 하나만 앵커 박힌 빌드처럼
    // 하게 하는 개발 빌드 전용 자리(`REMEDY_TEST_ANCHORED=yes`)로 잰다 — 룰 · 목록의 서명 확인은 그대로다. 대조: 그 자리
    // 없이(앵커 없는 개발 빌드) 같은 호출은 지금처럼 돈다.
    let lab = Lab::new("public_key_on_an_anchored_build_is_usage_error");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let rule = rule.as_str();
    let state = lab.state();
    let state = state.as_str();
    // 키 파일은 읽히지 않는다 — 거절은 키를 읽기 전이고, 대조의 상태 폴더에는 목록이 없어 키를 찾지 않는다.
    let key = lab.s("other.pub");
    std::fs::write(&key, b"not a key - never read\n").expect("키 자리");
    let key = key.as_str();
    let scanned = lab.scanned_plan(rule);
    let scan_json = scanned.with_file_name("scan.json");
    let scan_json = scan_json.to_string_lossy().to_string();
    let mark = lab.clear_mark().to_string_lossy().to_string();
    let (out, events, planned) = (
        lab.s("o-key"),
        lab.s("events.ndjson"),
        lab.s("plan-key.json"),
    );
    let calls: [(&str, Vec<&str>); 4] = [
        (
            "scan",
            vec![
                "scan",
                "--plugin",
                rule,
                "--out-dir",
                &out,
                "--state-dir",
                state,
                "--public-key",
                key,
            ],
        ),
        (
            "run",
            vec![
                "run",
                "--plugin",
                rule,
                "--yes",
                "--out-dir",
                &out,
                "--events",
                &events,
                "--state-dir",
                state,
                "--public-key",
                key,
            ],
        ),
        (
            "verify",
            vec![
                "verify",
                "--plugin",
                rule,
                "--state-dir",
                state,
                "--public-key",
                key,
            ],
        ),
        (
            "plan",
            vec![
                "plan",
                "--scan",
                &scan_json,
                "--plugin",
                rule,
                "--out",
                &planned,
                "--state-dir",
                state,
                "--public-key",
                key,
            ],
        ),
    ];
    for elevation in ["yes", "no"] {
        let env = [
            ("REMEDY_ELEVATION", elevation),
            ("REMEDY_TEST_CLEAR_MARK", mark.as_str()),
            ("REMEDY_TEST_ANCHORED", "yes"),
        ];
        for (what, args) in &calls {
            let o = remedy_env(&env, "ko", args);
            assert_eq!(o.code, 4, "{what} · 관리자 {elevation}: {}", o.text);
            assert!(lab.intact(&target), "{what}: 대상을 바꿨다\n{}", o.text);
            assert!(lab.no_quarantine(), "{what}: 격리물을 만들었다");
            for (name, p) in [
                ("결과 폴더가", &out),
                ("이벤트 파일이", &events),
                ("계획 파일이", &planned),
            ] {
                assert!(
                    !Path::new(p).exists(),
                    "{what} · 관리자 {elevation}: {name} 생겼다\n{}",
                    o.text
                );
            }
        }
    }
    assert!(
        !lab.clear_mark().exists(),
        "4 로 멈춘 verify 가 재평가 예약을 지웠다"
    );

    // 대조 — 앵커 없는 개발 빌드는 지금처럼 그 키를 받는다(목록이 없어 읽지는 않는다). 치료는 하지 않는다.
    let env = [
        ("REMEDY_ELEVATION", "yes"),
        ("REMEDY_TEST_CLEAR_MARK", mark.as_str()),
    ];
    let dev: [(&str, Vec<&str>, i32); 4] = [
        ("scan", calls[0].1.clone(), 2),
        (
            "run --dry-run",
            vec![
                "run",
                "--plugin",
                rule,
                "--dry-run",
                "--state-dir",
                state,
                "--public-key",
                key,
            ],
            2,
        ),
        ("verify", calls[2].1.clone(), 2),
        ("plan", calls[3].1.clone(), 2),
    ];
    for (what, args, want) in &dev {
        let o = remedy_env(&env, "ko", args);
        assert_eq!(o.code, *want, "대조 · 개발 빌드 {what}: {}", o.text);
    }
    assert!(lab.intact(&target), "대조가 대상을 바꿨다");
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
fn rule_for_another_os_is_usage_error() {
    // 다른 OS 의 룰(platforms 에 이 기계의 OS 가 없다 · 빈 목록 포함)은 이 기계를 검사 · 치료하지 않는다. 1.37.0 까지는
    // 엔진이 platforms 를 보지 않아, 이 시험의 룰처럼 경로가 이 기계에도 있으면 깨끗한 트리를 0 으로 읽고 감염된
    // 트리를 실제로 치료했다(1). 운영체제 분기는 런타임이다 — 룰의 글만 OS 마다 다르다. 회차 로그는 상태 폴더에 남을
    // 수 있어(룰을 연 자리가 그 뒤인 명령이 있다) 상태 폴더가 비었다고는 보지 않는다.
    let lab = Lab::new("rule_for_another_os_is_usage_error");
    lab.clean_tree();
    let other_os = if cfg!(windows) {
        "[linux]"
    } else {
        "[windows]"
    };
    let other = lab.rule_on("other.yaml", other_os);
    let empty = lab.rule_on("empty.yaml", "[]");
    let here = lab.rule();
    let (other, empty, here) = (other.as_str(), empty.as_str(), here.as_str());
    let state = lab.state();
    let state = state.as_str();
    let mark = lab.clear_mark().to_string_lossy().to_string();
    let env = [
        ("REMEDY_ELEVATION", "yes"),
        ("REMEDY_TEST_CLEAR_MARK", mark.as_str()),
    ];

    // (1) 깨끗한 트리 — 고치기 전의 오독(0)이 나는 자리다. 대조로 같은 룰을 이 OS 에 두면 0 이다.
    for (what, rule, out) in [("다른 OS", other, "o-other"), ("빈 목록", empty, "o-empty")] {
        let dir = lab.s(out);
        let o = remedy(
            "ko",
            &[
                "scan",
                "--plugin",
                rule,
                "--out-dir",
                &dir,
                "--state-dir",
                state,
            ],
        );
        assert_eq!(o.code, 4, "scan · {what}: {}", o.text);
        assert!(
            !lab.path(out).exists(),
            "scan · {what}: 검사 전에 끝났는데 결과 폴더가 생겼다\n{}",
            o.text
        );
    }
    let dir = lab.s("o-here");
    let o = remedy(
        "ko",
        &[
            "scan",
            "--plugin",
            here,
            "--out-dir",
            &dir,
            "--state-dir",
            state,
        ],
    );
    assert_eq!(o.code, 0, "대조 scan · 이 OS: {}", o.text);

    // (2) 감염 트리 — `--yes` 를 준 치료도 시작하지 않는다.
    let target = lab.infected_tree();
    let (out, events) = (lab.s("o-run"), lab.s("events.ndjson"));
    let o = remedy(
        "ko",
        &[
            "run",
            "--plugin",
            other,
            "--yes",
            "--out-dir",
            &out,
            "--events",
            &events,
            "--state-dir",
            state,
        ],
    );
    assert_eq!(o.code, 4, "run: {}", o.text);
    assert!(
        lab.intact(&target),
        "다른 OS 의 룰이 대상을 바꿨다\n{}",
        o.text
    );
    assert!(lab.no_quarantine(), "다른 OS 의 룰이 격리물을 만들었다");
    assert!(!lab.path("o-run").exists(), "run: 결과 폴더가 생겼다");
    assert!(
        !lab.path("events.ndjson").exists(),
        "run: 이벤트 파일이 생겼다"
    );

    // (3) verify — 다시 검사하지 않는다(판정 전에 멈추므로 재평가 예약도 그대로다).
    let o = remedy_env(
        &env,
        "ko",
        &["verify", "--plugin", other, "--state-dir", state],
    );
    assert_eq!(o.code, 4, "verify: {}", o.text);

    // (4) apply — 이 OS 의 룰이 지은 계획에 다른 OS 의 룰을 함께 주면 읽기 상한을 펴기 전에 멈춘다.
    let plan = lab.scanned_plan(here);
    let plan = plan.to_string_lossy().to_string();
    let o = remedy(
        "ko",
        &[
            "apply",
            "--plan",
            &plan,
            "--plugin",
            other,
            "--yes",
            "--state-dir",
            state,
        ],
    );
    assert_eq!(o.code, 4, "apply: {}", o.text);
    assert!(lab.intact(&target), "apply: 대상을 바꿨다\n{}", o.text);
    assert!(lab.no_quarantine(), "apply: 격리물을 만들었다");

    // 계약 밖의 `collect --plugin` 도 같은 문을 지난다 — 이 기계를 모으는 명령이다.
    let snapshot = lab.s("collected.json");
    let o = remedy(
        "ko",
        &[
            "collect",
            "--plugin",
            other,
            "--out",
            &snapshot,
            "--state-dir",
            state,
        ],
    );
    assert_eq!(o.code, 4, "collect: {}", o.text);
    assert!(
        !lab.path("collected.json").exists(),
        "collect: 스냅샷을 썼다"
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

    // `scan` 이 쓰는 줄만 본다 — `run` 만 쓰는 파일(`result.json`)은 검사가 쓰지 않는다.
    let files: Vec<Vec<String>> = contract_rows("files")
        .into_iter()
        .filter(|row| row_written_by(row, "scan"))
        .collect();
    assert!(!files.is_empty(), "files 블록에 scan 이 쓰는 줄이 없다");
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

/// files 블록 줄 하나의 `쓰는 명령` 칸에 `cmd` 가 드는가.
fn row_written_by(row: &[String], cmd: &str) -> bool {
    row.get(2).is_some_and(|w| {
        w.split('·')
            .any(|c| c.trim().trim_matches('`').trim() == cmd)
    })
}

/// files 블록에서 `쓰는 명령` 칸에 `cmd` 가 든 줄의 파일 이름.
fn files_written_by(cmd: &str) -> Vec<String> {
    let rows = contract_rows("files");
    assert!(!rows.is_empty(), "files 블록에 몸 줄이 없다");
    rows.iter()
        .filter(|row| row_written_by(row, cmd))
        .map(|row| row[0].clone())
        .collect()
}

/// 결과 파일 머리의 룰 신원 — `plugins` 가 그 룰 하나(id · version · `digest`)이고 개발 빌드라 `signer` 칸이 없다.
/// `host.version` 은 빈 글이 아니다(Windows 레지스트리 · 리눅스 os-release — CI 의 두 대상 모두 읽힌다).
fn assert_rule_identity(p: &Path, digest: &str) {
    let v = json(p);
    let what = p.display();
    let plugins = v["plugins"]
        .as_array()
        .unwrap_or_else(|| panic!("{what}: plugins 가 배열이 아니다: {v}"));
    assert_eq!(plugins.len(), 1, "{what}: plugins 가 룰 하나가 아니다: {v}");
    let p0 = &plugins[0];
    assert_eq!(p0["id"].as_str(), Some("contract-test"), "{what}: id");
    assert_eq!(p0["version"].as_str(), Some("1.0.0"), "{what}: version");
    assert_eq!(p0["digest"].as_str(), Some(digest), "{what}: digest");
    assert!(
        p0.get("signer").is_none(),
        "{what}: 개발 빌드인데 signer 칸이 있다: {p0}"
    );
    let host = v["host"]["version"].as_str().unwrap_or_default();
    assert!(
        !host.trim().is_empty(),
        "{what}: host.version 이 비었다: {v}"
    );
}

#[test]
fn result_files_carry_the_rule_identity() {
    // 결과 파일 머리의 `plugins[0]` 이 그 결과를 낸 룰이다 — `scan` · `run --out-dir` 의 세 파일과 `verify --out` 의 파일.
    // 개발 빌드의 digest 는 읽은 룰 파일 · `rules/*.yar` 로 `MANIFEST` 와 같은 꼴의 목록을 지은 sha256 이다 — 기대 글은
    // 여기서 직접 짓는다(엔진의 목록 짓기를 부르지 않는다). 참조하지 않는 `.yar` 하나를 두어 그 파일도 든 것을 본다.
    let lab = Lab::new("result_files_carry_the_rule_identity");
    lab.clean_tree();
    let rule = lab.rule();
    let yar: &[u8] = b"rule a { condition: false }\n";
    std::fs::create_dir_all(lab.path("rules")).expect("rules 폴더");
    std::fs::write(lab.path("rules").join("a.yar"), yar).expect("yar");
    let yaml = std::fs::read(&rule).expect("룰");
    let sha = remedy_trust::sha256_hex;
    let list = format!(
        "# remedy plugin manifest v1\n{}  plugin.yaml\n{}  rules/a.yar\n",
        sha(&yaml),
        sha(yar)
    );
    let digest = format!("sha256:{}", sha(list.as_bytes()));
    let mark = lab.clear_mark().to_string_lossy().to_string();
    let env = [
        ("REMEDY_ELEVATION", "yes"),
        ("REMEDY_TEST_CLEAR_MARK", mark.as_str()),
    ];

    // 세 파일 — files 블록에서 `scan` 이 쓰는 줄(`run --out-dir` 도 같은 셋을 쓴다).
    let three = files_written_by("scan");
    for name in ["artifacts.json", "scan.json", "plan.json"] {
        assert!(
            three.iter().any(|n| n == name),
            "files 블록에서 scan 이 쓰는 줄에 {name} 가 없다: {three:?}"
        );
    }
    let o = remedy(
        "ko",
        &[
            "scan",
            "--plugin",
            &rule,
            "--out-dir",
            &lab.s("out"),
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 0, "scan: {}", o.text);
    for name in &three {
        assert_rule_identity(&lab.path("out").join(name), &digest);
    }

    let target = lab.infected_tree();
    let run_id = lab.treat_into(&rule, &target, "treat-out");
    let by_run = files_written_by("run");
    for name in &three {
        assert!(
            by_run.contains(name),
            "files 블록에서 {name} 를 run 이 쓰지 않는다"
        );
        assert_rule_identity(&lab.path("treat-out").join(name), &digest);
    }

    let again = lab.s("verify.json");
    let o = remedy_env(
        &env,
        "ko",
        &[
            "verify",
            "--run",
            &run_id,
            "--plugin",
            &rule,
            "--out",
            &again,
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 0, "verify: {}", o.text);
    assert_rule_identity(Path::new(&again), &digest);
}

#[test]
fn run_writes_result_json_only_for_finished_treatment() {
    // 결과 파일 `result.json`(`remedy.result`)은 `run --out-dir` 이 수행을 마친 실행(1 · 3)에만 쓴다. `scan` · `run` 은
    // 세 파일을 쓰기 바로 앞에 같은 폴더의 지난 `result.json` 을 지운다 — 그래서 '없다' 를 볼 때마다 지난 파일이 있는
    // 상태를 먼저 다시 만든다(앞 단계가 이미 지운 폴더로 재면 그 명령이 지우지 않아도 지난다).
    let lab = Lab::new("run_writes_result_json_only_for_finished_treatment");
    let rule = lab.rule();
    let out = lab.s("out");
    let state = lab.state();
    let result = lab.path("out").join("result.json");
    let plan = lab.path("out").join("plan.json");
    // 문서의 files 블록이 약속한 줄 — 이름 · kind 와 '`run` 만 쓴다'.
    let row = contract_rows("files")
        .into_iter()
        .find(|row| row[0] == "result.json")
        .expect("files 블록에 result.json 줄이 없다");
    let kind = row[1].clone();
    assert!(
        row_written_by(&row, "run") && !row_written_by(&row, "scan"),
        "files 블록의 result.json 줄은 run 만 쓴다고 적어야 한다: {row:?}"
    );
    let run = |events: Option<&str>| {
        let mut args = vec![
            "run",
            "--plugin",
            rule.as_str(),
            "--yes",
            "--out-dir",
            out.as_str(),
            "--state-dir",
            state.as_str(),
        ];
        if let Some(e) = events {
            args.extend(["--events", e]);
        }
        remedy("ko", &args)
    };

    // (1) 치료를 마친 run(1) — 같은 회차의 결과 파일이 생긴다.
    let target = lab.infected_tree();
    let events = lab.s("events.ndjson");
    let o = run(Some(&events));
    assert_eq!(o.code, 1, "치료: {}", o.text);
    assert!(
        result.is_file(),
        "치료를 마쳤는데 result.json 이 없다\n{}",
        o.text
    );
    let (v, p) = (json(&result), json(&plan));
    assert_eq!(v["kind"].as_str(), Some(kind.as_str()), "kind: {v}");
    assert_eq!(
        v["core"]["version"].as_str(),
        Some(VERSION),
        "core.version: {v}"
    );
    let first = run_id_of(&result);
    assert_eq!(
        first,
        run_id_of(&plan),
        "result.json 의 run_id 가 plan.json 과 다르다"
    );
    let text = std::fs::read_to_string(&events).expect("이벤트 파일");
    let started: serde_json::Value =
        serde_json::from_str(text.lines().next().unwrap_or_default()).expect("첫 이벤트 줄");
    assert_eq!(started["event"], "started", "첫 줄: {text}");
    assert_eq!(
        started["run_id"].as_str(),
        Some(first.as_str()),
        "result.json 의 run_id 가 started 줄과 다르다: {text}"
    );
    assert_eq!(v["host"], p["host"], "머리의 host 가 plan.json 과 다르다");
    assert_eq!(
        v["plugins"], p["plugins"],
        "머리의 plugins 가 plan.json 과 다르다"
    );
    assert_eq!(
        v["exit_code"].as_str(),
        Some("remediated"),
        "exit_code: {v}"
    );
    let results = v["results"]
        .as_array()
        .unwrap_or_else(|| panic!("results 가 배열이 아니다: {v}"));
    assert!(!results.is_empty(), "results 가 비었다: {v}");
    for r in results {
        assert_eq!(r["outcome"].as_str(), Some("done"), "항목: {r}");
    }

    // (2) 지난 result.json 이 있는 폴더에 scan(0) — 지운다.
    assert!(!target.exists(), "치료했는데 대상이 남았다");
    let o = remedy(
        "ko",
        &[
            "scan",
            "--plugin",
            &rule,
            "--out-dir",
            &out,
            "--state-dir",
            &state,
        ],
    );
    assert_eq!(o.code, 0, "scan: {}", o.text);
    assert!(
        !result.exists(),
        "scan 뒤에 지난 result.json 이 남았다\n{}",
        o.text
    );
    assert_ne!(
        run_id_of(&plan),
        first,
        "scan 이 plan.json 을 새로 쓰지 않았다"
    );

    // (3) 지난 result.json 을 다시 만든다 — 다시 감염시켜 치료(1). 새 회차의 것으로 바뀐다.
    std::fs::write(&target, BODY).expect("다시 감염");
    let o = run(None);
    assert_eq!(o.code, 1, "다시 치료: {}", o.text);
    assert!(
        result.is_file(),
        "다시 치료했는데 result.json 이 없다\n{}",
        o.text
    );
    let second = run_id_of(&result);
    assert_eq!(
        second,
        run_id_of(&plan),
        "새 result.json 의 run_id 가 plan.json 과 다르다"
    );
    assert_ne!(second, first, "result.json 이 지난 회차의 것이다");

    // (4) 지난 result.json 이 있는 폴더에 바꿀 것이 없는 run(0) — 세 파일은 새로 쓰고 결과 파일은 지운다.
    let o = run(None);
    assert_eq!(o.code, 0, "바꿀 것이 없는 run: {}", o.text);
    assert!(
        !result.exists(),
        "치료하지 않은 run 뒤에 지난 result.json 이 남았다\n{}",
        o.text
    );
    assert_ne!(
        run_id_of(&plan),
        second,
        "run 이 plan.json 을 새로 쓰지 않았다"
    );
}

#[test]
fn run_result_items_carry_the_backed_up_file_sha256() {
    // 결과 파일의 파일 항목은 바꾸기 전에 담은 그 파일 바이트의 SHA-256(소문자 hex)을 싣는다. 기대 값은 여기서 짓는다
    // — 64자 해시를 시험에 박지 않는다.
    let lab = Lab::new("run_result_items_carry_the_backed_up_file_sha256");
    let target = lab.infected_tree();
    let rule = lab.rule();
    lab.treat_into(&rule, &target, "out");
    let v = json(&lab.path("out").join("result.json"));
    let results = v["results"]
        .as_array()
        .unwrap_or_else(|| panic!("results 가 배열이 아니다: {v}"));
    let files: Vec<&serde_json::Value> = results
        .iter()
        .filter(|r| r["op"].as_str().is_some_and(|op| op.starts_with("file.")))
        .collect();
    assert!(!files.is_empty(), "파일 항목이 없다: {v}");
    let want = remedy_trust::sha256_hex(BODY);
    for r in files {
        assert_eq!(r["sha256"].as_str(), Some(want.as_str()), "항목: {r}");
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
fn treatment_events_in_a_place_it_reads_or_writes_is_four_and_changes_nothing() {
    // 이벤트 파일은 열 때 비운다 — 1.37.0 까지 run · apply · resume 은 상태 폴더의 파일이나 이 실행이 읽는 파일(열쇠말 ·
    // 계획 · 룰)과 같은 경로도 받아 그 파일을 비웠다. 이제 수행에 들어가기 전에 4 이고 이 기계와 그 파일을 바꾸지 않는다.
    // 결과 폴더 안의 다른 이름(운영 예시 `out/run.ndjson`)은 그대로 받는다.
    let lab =
        Lab::new("treatment_events_in_a_place_it_reads_or_writes_is_four_and_changes_nothing");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let out = lab.path("out");
    let pass = lab.path("pass.txt");
    std::fs::write(&pass, "contract").expect("열쇠말 파일");
    let state = lab.state();
    let run = |events: &Path| {
        remedy(
            "ko",
            &[
                "--status-file",
                &lab.st(),
                "run",
                "--plugin",
                &rule,
                "--yes",
                "--out-dir",
                &out.to_string_lossy(),
                "--passphrase-file",
                &pass.to_string_lossy(),
                "--events",
                &events.to_string_lossy(),
                "--state-dir",
                &state,
            ],
        )
    };
    // 치료 대상 · 서명 없는 룰의 rules 폴더 안도 받지 않는다(대상을 비우면 그 바이트가 격리물에 담겨 원본이 사라진다).
    let cases: [(PathBuf, &str); 6] = [
        (lab.path("state").join("new.ndjson"), "events_in_state_dir"),
        (out.join("plan.json"), "events_same_file"),
        (pass.clone(), "events_same_file"),
        (PathBuf::from(&rule), "events_same_file"),
        (target.clone(), "events_same_file"),
        (lab.path("rules").join("x.ndjson"), "events_same_file"),
    ];
    for (events, detail) in &cases {
        let before = std::fs::read(events).ok();
        let o = run(events);
        assert_ended(&o, &lab.status(), "bad_arguments", Some(detail));
        if events.ends_with("plan.json") {
            // 검사는 마쳐 계획 파일을 썼다 — 그 파일을 비우지 않는다.
            let plan = std::fs::read(events).expect("계획 파일");
            assert!(
                serde_json::from_slice::<serde_json::Value>(&plan).is_ok(),
                "계획 파일을 비웠다"
            );
        } else {
            assert_eq!(
                std::fs::read(events).ok(),
                before,
                "--events {} 를 건드렸다",
                events.display()
            );
        }
        assert!(
            lab.intact(&target),
            "4 로 멈출 치료가 대상을 바꿨다\n{}",
            o.text
        );
        assert!(
            lab.no_quarantine(),
            "4 로 멈출 치료가 격리물을 만들었다\n{}",
            o.text
        );
    }

    // 서명된 룰 폴더(MANIFEST 가 있다)는 그 안 전부를 받지 않는다 — 파일 하나만 생겨도 다음 실행이 서명 불일치로 멈춘다.
    // 앵커 없는 개발 빌드는 MANIFEST 를 보지 않고 룰을 열므로 자리 표시 파일로 그 폴더를 꾸민다.
    let signed = lab.path("signed");
    std::fs::create_dir_all(&signed).expect("룰 폴더");
    std::fs::copy(&rule, signed.join("plugin.yaml")).expect("룰 사본");
    std::fs::write(signed.join("MANIFEST"), b"placeholder\n").expect("자리 표시 MANIFEST");
    let inside = signed.join("run.ndjson");
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "run",
            "--plugin",
            &signed.join("plugin.yaml").to_string_lossy(),
            "--yes",
            "--out-dir",
            &out.to_string_lossy(),
            "--events",
            &inside.to_string_lossy(),
            "--state-dir",
            &state,
        ],
    );
    assert_ended(&o, &lab.status(), "bad_arguments", Some("events_same_file"));
    assert!(
        !inside.exists(),
        "서명된 룰 폴더에 파일을 만들었다\n{}",
        o.text
    );
    assert!(
        lab.intact(&target),
        "4 로 멈출 치료가 대상을 바꿨다\n{}",
        o.text
    );

    // apply 의 계획 파일 · resume 의 저널.
    let plan = lab.path("kept-plan.json");
    std::fs::copy(out.join("plan.json"), &plan).expect("계획 사본");
    let plan_before = std::fs::read(&plan).ok();
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "apply",
            "--plan",
            &plan.to_string_lossy(),
            "--plugin",
            &rule,
            "--yes",
            "--events",
            &plan.to_string_lossy(),
            "--state-dir",
            &state,
        ],
    );
    assert_ended(&o, &lab.status(), "bad_arguments", Some("events_same_file"));
    assert_eq!(
        std::fs::read(&plan).ok(),
        plan_before,
        "apply 가 계획 파일을 비웠다"
    );
    assert!(
        lab.intact(&target),
        "4 로 멈출 apply 가 대상을 바꿨다\n{}",
        o.text
    );

    // 결과 폴더 안의 다른 이름은 받는다 — 치료한다(1).
    let fine = out.join("run.ndjson");
    let o = run(&fine);
    assert_eq!(
        o.code, 1,
        "결과 폴더 안의 이벤트 파일을 받지 않았다\n{}",
        o.text
    );
    assert!(!target.exists(), "치료했는데 대상이 남았다\n{}", o.text);
    let run_id = run_id_of(&out.join("plan.json"));

    lab.stop_before_destroying(&run_id);
    std::fs::write(&target, BODY).expect("대상을 되살리기");
    let journal = lab
        .path("state")
        .join("journal")
        .join(format!("{run_id}.jsonl"));
    let journal_before = std::fs::read(&journal).ok();
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "resume",
            "--run",
            &run_id,
            "--plugin",
            &rule,
            "--yes",
            "--events",
            &journal.to_string_lossy(),
            "--state-dir",
            &state,
        ],
    );
    assert_ended(
        &o,
        &lab.status(),
        "bad_arguments",
        Some("events_in_state_dir"),
    );
    assert_eq!(
        std::fs::read(&journal).ok(),
        journal_before,
        "resume 이 저널을 비웠다"
    );
    assert!(
        lab.intact(&target),
        "4 로 멈출 resume 이 대상을 바꿨다\n{}",
        o.text
    );
}

#[test]
fn treatment_events_at_another_name_or_not_a_plain_file_is_four_and_changes_nothing() {
    // 이벤트 파일은 보통 파일 자리만 연다(2026-12-17). 다른 이름(하드 링크)도 가진 파일은 비우지 않는다 — 그 이름이 상태 폴더의
    // 키 · 격리물 · 저널이나 치료 대상인지는 이름으로 알 수 없다. 폴더 · 장치(리눅스 /dev/null · Windows NUL)는 열지 않는다.
    // 모두 4(output_unwritable · events_file)이고 이 기계와 그 파일을 바꾸지 않는다. restore 도 같은 함수로 연다.
    let lab = Lab::new(
        "treatment_events_at_another_name_or_not_a_plain_file_is_four_and_changes_nothing",
    );
    let target = lab.infected_tree();
    let rule = lab.rule();
    let state = lab.state();
    let key = lab.path("key.bin");
    std::fs::write(&key, b"secret").expect("키 자리");
    let alias = lab.path("alias.ndjson");
    std::fs::hard_link(&key, &alias).expect("하드 링크");
    let folder = lab.path("folder");
    std::fs::create_dir_all(&folder).expect("폴더");
    let mut places = vec![
        alias.to_string_lossy().into_owned(),
        folder.to_string_lossy().into_owned(),
    ];
    places.push(if cfg!(windows) { "NUL" } else { "/dev/null" }.to_string());
    for events in &places {
        let o = remedy(
            "ko",
            &[
                "--status-file",
                &lab.st(),
                "run",
                "--plugin",
                &rule,
                "--yes",
                "--events",
                events,
                "--state-dir",
                &state,
            ],
        );
        assert_ended(&o, &lab.status(), "output_unwritable", Some("events_file"));
        assert!(
            lab.intact(&target),
            "--events {events}: 4 로 멈출 치료가 대상을 바꿨다\n{}",
            o.text
        );
        assert!(
            lab.no_quarantine(),
            "--events {events}: 4 로 멈출 치료가 격리물을 만들었다\n{}",
            o.text
        );
    }
    assert_eq!(
        std::fs::read(&key).ok().as_deref(),
        Some(&b"secret"[..]),
        "하드 링크로 키를 비웠다"
    );
    assert!(folder.is_dir(), "폴더를 건드렸다");

    // 이 실행이 읽는 파일(열쇠말 파일)의 하드 링크는 신원이 같아 같은 파일이다 — 여는 자리보다 먼저 bad_arguments ·
    // events_same_file 로 거절한다.
    let pass = lab.path("pass.txt");
    std::fs::write(&pass, "contract").expect("열쇠말 파일");
    let pass_alias = lab.path("pass-alias.ndjson");
    std::fs::hard_link(&pass, &pass_alias).expect("열쇠말 파일의 하드 링크");
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "run",
            "--plugin",
            &rule,
            "--yes",
            "--passphrase-file",
            &pass.to_string_lossy(),
            "--events",
            &pass_alias.to_string_lossy(),
            "--state-dir",
            &state,
        ],
    );
    assert_ended(&o, &lab.status(), "bad_arguments", Some("events_same_file"));
    assert_eq!(
        std::fs::read_to_string(&pass).ok().as_deref(),
        Some("contract"),
        "하드 링크로 열쇠말 파일을 비웠다"
    );
    assert!(
        lab.intact(&target),
        "4 로 멈출 치료가 대상을 바꿨다\n{}",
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
fn verify_without_a_verdict_keeps_the_reboot_check() {
    // 재부팅 뒤 재평가 예약은 판정(0 · 2 · 3 · 6)을 낸 `verify` 만 지운다 — 판정 전에 멈춘 4 · 7 은 이 기계를 바꾸지
    // 않는다. 1.37.0 까지는 인자를 해석하기 전에 지워, 모르는 옵션 하나로 끝난 호출도 예약을 지웠다. 이 기계의 실제
    // 예약(HKLM RunOnce · systemd 유닛) 대신 표지 파일로 본다(개발 빌드 전용 `REMEDY_TEST_CLEAR_MARK`). 서명 · 폐기 5
    // 는 개발 빌드라 재지 않는다(문서 §8). 멈추는 자리를 차례대로 둔다 — 해석 · 룰 열기 · 회차 로그 · 저장된 계획.
    let lab = Lab::new("verify_without_a_verdict_keeps_the_reboot_check");
    lab.clean_tree();
    let (rule, state, absent) = (lab.rule(), lab.state(), lab.s("absent/plugin.yaml"));
    let (rule, state, absent) = (rule.as_str(), state.as_str(), absent.as_str());
    let mark = lab.clear_mark();
    let mark_s = mark.to_string_lossy().to_string();
    let env = [
        ("REMEDY_ELEVATION", "yes"),
        ("REMEDY_TEST_CLEAR_MARK", mark_s.as_str()),
    ];
    let panic_env = [
        ("REMEDY_ELEVATION", "yes"),
        ("REMEDY_TEST_CLEAR_MARK", mark_s.as_str()),
        ("REMEDY_PANIC_TEST", "1"),
    ];
    // (무엇 · 환경 · 인자 · 기대하는 종료 코드)
    type Stop<'a> = (&'a str, &'a [(&'a str, &'a str)], Vec<&'a str>, i32);
    let stops: [Stop<'_>; 4] = [
        (
            "모르는 옵션",
            &env,
            vec!["verify", "--plugin", rule, "--state-dir", state, "--nope"],
            4,
        ),
        (
            "없는 룰",
            &env,
            vec!["verify", "--plugin", absent, "--state-dir", state],
            4,
        ),
        (
            "회차 로그를 열다 난 패닉",
            &panic_env,
            vec!["verify", "--plugin", rule, "--state-dir", state],
            7,
        ),
        (
            "저장된 계획이 없는 --run",
            &env,
            vec![
                "verify",
                "--plugin",
                rule,
                "--run",
                "run-none",
                "--state-dir",
                state,
            ],
            4,
        ),
    ];
    for (what, env, args, want) in &stops {
        let o = remedy_env(env, "ko", args);
        assert_eq!(o.code, *want, "{what}: {}", o.text);
        assert!(
            !mark.exists(),
            "{what}: 판정 전에 멈춘 verify 가 재부팅 뒤 재평가 예약을 지웠다\n{}",
            o.text
        );
    }

    // 판정을 낸 verify 는 지운다 — 깨끗함 0 · 다시 찾음 2.
    let judged = ["verify", "--plugin", rule, "--state-dir", state];
    let o = remedy_env(&env, "ko", &judged);
    assert_eq!(o.code, 0, "깨끗한 트리: {}", o.text);
    assert!(
        mark.exists(),
        "판정 0 을 낸 verify 가 예약을 지우지 않았다\n{}",
        o.text
    );
    std::fs::remove_file(&mark).expect("표지 지우기");
    lab.infected_tree();
    let o = remedy_env(&env, "ko", &judged);
    assert_eq!(o.code, 2, "감염 트리: {}", o.text);
    assert!(
        mark.exists(),
        "판정 2 를 낸 verify 가 예약을 지우지 않았다\n{}",
        o.text
    );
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

/// NDJSON 파일의 줄 — 빈 줄은 건너뛴다.
fn ndjson(p: &Path) -> Vec<serde_json::Value> {
    let text = std::fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("NDJSON 이 아니다: {l}: {e}")))
        .collect()
}

/// 그 종류(`event` 칸)의 줄만.
fn of_kind<'a>(lines: &'a [serde_json::Value], kind: &str) -> Vec<&'a serde_json::Value> {
    lines.iter().filter(|l| l["event"] == kind).collect()
}

/// 치료한 대상 하나 — 경로 · 치료 이벤트의 `action.target` · `action.entry`.
struct Treated {
    path: PathBuf,
    target: String,
    entry: String,
}

impl Lab {
    /// 대상 둘(`payload.evil` · `second.evil`)을 `run --yes --events` 로 치료한다. 회차 번호와, 대상마다 그 이벤트 파일의
    /// `action` 결과 줄이 실은 `target` · `entry` 를 돌려준다 — 대상마다 결과 줄이 하나이고 `entry` 가 서로 다른지도 본다.
    fn treat_two(&self) -> (String, Vec<Treated>) {
        let first = self.infected_tree();
        let second = self.path("tree").join("app").join("second.evil");
        std::fs::write(&second, BODY).expect("둘째 대상");
        let rule = self.rule();
        let events = self.path("treat.ndjson");
        let o = remedy(
            "ko",
            &[
                "run",
                "--plugin",
                &rule,
                "--yes",
                "--out-dir",
                &self.s("treat-out"),
                "--events",
                &events.to_string_lossy(),
                "--state-dir",
                &self.state(),
            ],
        );
        assert_eq!(o.code, 1, "치료가 서지 않았다\n{}", o.text);
        let lines = ndjson(&events);
        let actions = of_kind(&lines, "action");
        let treated: Vec<Treated> = [first, second]
            .into_iter()
            .map(|path| {
                assert!(!path.exists(), "치료했는데 대상이 남았다\n{}", o.text);
                let name = path.file_name().unwrap().to_string_lossy().to_string();
                let hits: Vec<&&serde_json::Value> = actions
                    .iter()
                    .filter(|l| l["target"].as_str().is_some_and(|t| t.ends_with(&name)))
                    .collect();
                assert_eq!(hits.len(), 1, "{name} 의 action 줄: {lines:?}");
                let entry = hits[0]["entry"]
                    .as_str()
                    .unwrap_or_else(|| panic!("{name} 의 action 줄에 entry 가 없다: {lines:?}"));
                Treated {
                    target: hits[0]["target"].as_str().unwrap().to_string(),
                    entry: entry.to_string(),
                    path,
                }
            })
            .collect();
        assert_ne!(
            treated[0].entry, treated[1].entry,
            "두 대상의 entry 가 같다: {lines:?}"
        );
        (
            run_id_of(&self.path("treat-out").join("plan.json")),
            treated,
        )
    }

    /// 넘겨받은 격리물을 봉인한다 — 이 기계의 저널에 그 회차(`run-handed-over`)의 기록이 없다. 항목마다 (되돌릴 자리,
    /// 바이트)이고 열쇠말 `contract` 로 연다. (격리물 파일, 열쇠말 파일)을 돌려준다.
    fn seal_handed(&self, entries: &[(&str, &[u8])]) -> (String, String) {
        let files: Vec<_> = entries
            .iter()
            .map(|(o, c)| (remedy_sdk::EntryKind::File, *o, *c))
            .collect();
        self.seal_handed_as(&files)
    }

    /// [`Lab::seal_handed`] 와 같되 항목마다 종류를 준다.
    fn seal_handed_as(&self, entries: &[(remedy_sdk::EntryKind, &str, &[u8])]) -> (String, String) {
        let key = remedy_core::quarantine::ContentKey::generate().expect("내용 키");
        let header = remedy_core::quarantine::Header {
            run_id: "run-handed-over".into(),
            created: "2026-12-15T00:00:00Z".into(),
            core_version: VERSION.into(),
            cipher: "xchacha20poly1305".into(),
            wraps: vec![remedy_quarantine::wrap_with_passphrase("contract", &key).expect("열쇠말")],
        };
        let mut b = remedy_quarantine::Builder::new(header, "contract-fixture");
        for (kind, origin, content) in entries {
            b.add(remedy_quarantine::Entry {
                kind: *kind,
                origin: (*origin).to_string(),
                meta: serde_json::json!({}),
                content: content.to_vec(),
            });
        }
        std::fs::write(self.path("handed.rq"), b.seal(&key).expect("봉인")).expect("격리물");
        std::fs::write(self.path("pass.txt"), "contract").expect("열쇠말 파일");
        (self.s("handed.rq"), self.s("pass.txt"))
    }

    /// [`Lab::seal_handed_as`] 의 회차에서 항목 `e0` · `e1` … 을 이 기계가 `targets` 에서 담았다고 적은 저널 — 제자리 복원은
    /// 이 기록이 있어야 한다.
    fn vouch_handed(&self, targets: &[&str]) {
        let dir = Path::new(&self.state()).join("journal");
        std::fs::create_dir_all(&dir).expect("저널 폴더");
        let mut text = String::new();
        for (i, target) in targets.iter().enumerate() {
            let seq = i + 1;
            for line in [
                serde_json::json!({"rec": "intent", "seq": seq, "op": "file.quarantine_only", "target": target}),
                serde_json::json!({"rec": "backup", "seq": seq, "entry_id": format!("e{i}")}),
            ] {
                text.push_str(&format!("{line}\n"));
            }
        }
        std::fs::write(dir.join("run-handed-over.jsonl"), text).expect("저널");
    }
}

#[test]
fn restore_events_report_each_entry() {
    // 1.37.0 까지 restore 는 --events 를 받고 아무것도 쓰지 않았다 — 항목마다의 결과는 화면에만 있었다.
    let lab = Lab::new("restore_events_report_each_entry");
    let (run_id, treated) = lab.treat_two();
    let events = lab.path("restore.ndjson");
    let o = remedy(
        "ko",
        &[
            "restore",
            "--run",
            &run_id,
            "--yes",
            "--events",
            &events.to_string_lossy(),
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 0, "{}", o.text);
    for t in &treated {
        assert!(lab.intact(&t.path), "되돌리지 않았다\n{}", o.text);
    }
    let lines = ndjson(&events);
    assert_eq!(lines.len(), 4, "시작 · 항목 둘 · 끝: {lines:?}");
    assert_eq!(lines[0]["event"], "restore_started", "{lines:?}");
    assert_eq!(
        lines[0]["run_id"].as_str(),
        Some(run_id.as_str()),
        "{lines:?}"
    );
    assert_eq!(lines[0]["items"].as_u64(), Some(2), "{lines:?}");
    let entries = of_kind(&lines, "restore_entry");
    for t in &treated {
        let hit: Vec<_> = entries
            .iter()
            .filter(|e| e["id"] == t.entry.as_str())
            .collect();
        assert_eq!(hit.len(), 1, "{} 의 restore_entry: {lines:?}", t.entry);
        assert_eq!(hit[0]["outcome"], "done", "{lines:?}");
        assert_eq!(
            hit[0]["dest"].as_str(),
            Some(t.target.as_str()),
            "{lines:?}"
        );
        assert!(hit[0].get("error").is_none(), "{lines:?}");
    }
    let last = &lines[3];
    assert_eq!(last["event"], "restore_finished", "{lines:?}");
    assert_eq!(
        (last["done"].as_u64(), last["failed"].as_u64()),
        (Some(2), Some(0)),
        "{lines:?}"
    );
}

#[test]
fn restore_cut_after_one_entry_leaves_only_that_entry_line() {
    // restore 는 항목 하나를 쓸 때마다 restore_entry 를 낸다(§2) — 몰아서 끝에 내면 도중에 끊긴 되돌리기의 파일에 시작
    // 줄만 남는다. 개발 빌드 전용 REMEDY_TEST_PANIC_AFTER_ENTRIES 가 항목 하나를 쓴 뒤 패닉해 끊는다 — 패닉 훅이
    // 7 · crashed 로 끝내므로 버퍼에 남은 줄도 잃는다(그래서 버퍼에 모아 두는 꼴도 여기서 잡힌다).
    let lab = Lab::new("restore_cut_after_one_entry_leaves_only_that_entry_line");
    let (run_id, treated) = lab.treat_two();
    let events = lab.path("restore.ndjson");
    let o = remedy_env(
        &[
            ("REMEDY_ELEVATION", "yes"),
            ("REMEDY_TEST_PANIC_AFTER_ENTRIES", "1"),
        ],
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "restore",
            "--run",
            &run_id,
            "--yes",
            "--events",
            &events.to_string_lossy(),
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_ended(&o, &lab.status(), "crashed", Some("panic"));
    // 알림 줄에만 있는 앞머리로 본다 — 패닉 훅이 찍는 패닉 내용에도 변수 이름이 든다.
    assert!(
        o.stderr.contains("알림: REMEDY_TEST_PANIC_AFTER_ENTRIES"),
        "시험 자리를 쓴다는 알림이 없다\n{}",
        o.text
    );
    let lines = ndjson(&events);
    assert_eq!(lines.len(), 2, "시작 · 쓴 항목 하나: {lines:?}");
    assert_eq!(lines[0]["event"], "restore_started", "{lines:?}");
    assert_eq!(lines[1]["event"], "restore_entry", "{lines:?}");
    assert_eq!(lines[1]["outcome"], "done", "{lines:?}");
    let id = lines[1]["id"].as_str().expect("restore_entry 의 id");
    assert!(
        treated.iter().any(|t| t.entry == id),
        "치료 이벤트에 없는 항목이다: {id} · {lines:?}"
    );
    // 줄이 있는 항목만 제자리에 돌아왔다 — 줄과 디스크가 같은 말을 한다.
    for t in &treated {
        if t.entry == id {
            assert!(lab.intact(&t.path), "줄이 있는데 되돌리지 않았다: {id}");
        } else {
            assert!(!t.path.exists(), "줄이 없는데 되돌렸다: {}", t.entry);
        }
    }
}

#[test]
fn an_action_that_is_not_backed_up_has_no_entry_in_its_done_line() {
    // action.entry 는 격리물에 담는 Action 의 결과 줄에만 실린다(§2). 담지 않는 Op 의 done 줄을 실행 파일 끝에서 만드는
    // 길 — 없는 실행 파일을 지목한 process.kill 은 아무것도 죽이지 않고 done 이다. 담는 격리와 한 계획에 넣는다.
    let lab = Lab::new("an_action_that_is_not_backed_up_has_no_entry_in_its_done_line");
    let target = lab.infected_tree();
    let plan = serde_json::json!({
        "schema_version": 1,
        "kind": "remedy.plan",
        "run_id": "run-contract-entry",
        "created": "2026-12-17T00:00:00Z",
        "host": { "hostname": "h", "os": "windows", "version": "10", "arch": "amd64" },
        "core": { "version": "0", "build": "d" },
        "plugins": [],
        // 대상 수 상한은 계획기가 늘 적는 칸이다 — 실행 전 다시 검사가 본다.
        "actions": [
            {
                "seq": 1, "op": "process.kill",
                "match": { "image_path": lab.s("absent/ghost.exe") },
                "max_targets": 8,
                "because": ["g0"], "reversible": false, "risk": "medium"
            },
            {
                "seq": 2, "op": "file.quarantine_only", "target": target.to_string_lossy(),
                "because": ["g0"], "reversible": true, "risk": "low"
            }
        ],
        "verdicts": ["g0"],
        // 계획기가 싣는 읽기 상한 — 없으면 파일 대상은 실행 전 다시 검사가 막는다.
        "scan_roots": [lab.s("tree")]
    });
    let plan_file = lab.path("plan.json");
    std::fs::write(&plan_file, serde_json::to_vec_pretty(&plan).unwrap()).expect("계획");
    let events = lab.path("events.ndjson");
    let o = remedy(
        "ko",
        &[
            "apply",
            "--plan",
            &plan_file.to_string_lossy(),
            "--yes",
            "--events",
            &events.to_string_lossy(),
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 1, "{}", o.text);
    assert!(!target.exists(), "격리하지 않았다\n{}", o.text);
    let lines = ndjson(&events);
    let actions = of_kind(&lines, "action");
    let of = |seq: u64| -> Vec<&&serde_json::Value> {
        actions.iter().filter(|l| l["seq"] == seq).collect()
    };
    let kill = of(1);
    assert_eq!(kill.len(), 1, "{lines:?}");
    assert_eq!(kill[0]["outcome"], "done", "{lines:?}");
    assert!(
        kill[0].get("entry").is_none(),
        "담지 않는 Op 의 done 줄에 entry 가 실렸다: {lines:?}"
    );
    let file = of(2);
    assert_eq!(file.len(), 1, "{lines:?}");
    assert_eq!(file[0]["outcome"], "done", "{lines:?}");
    assert!(
        file[0]["entry"].as_str().is_some_and(|e| !e.is_empty()),
        "담는 Action 의 done 줄에 entry 가 없다: {lines:?}"
    );
}

#[test]
fn restore_entry_from_events_puts_back_only_that_entry() {
    // 1.37.0 까지 치료의 --events 에는 격리물 항목 id 가 없어, --entry 에 줄 값을 사람용 미리 보기 화면에서만 얻었다.
    let lab = Lab::new("restore_entry_from_events_puts_back_only_that_entry");
    let (run_id, treated) = lab.treat_two();
    let (stay, back) = (&treated[0], &treated[1]);
    let events = lab.path("restore.ndjson");
    let o = remedy(
        "ko",
        &[
            "restore",
            "--run",
            &run_id,
            "--entry",
            &back.entry,
            "--yes",
            "--events",
            &events.to_string_lossy(),
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 0, "{}", o.text);
    assert!(
        lab.intact(&back.path),
        "고른 항목을 되돌리지 않았다\n{}",
        o.text
    );
    assert!(
        !stay.path.exists(),
        "고르지 않은 항목을 되돌렸다\n{}",
        o.text
    );
    let lines = ndjson(&events);
    assert_eq!(lines.len(), 3, "시작 · 항목 하나 · 끝: {lines:?}");
    assert_eq!(lines[0]["event"], "restore_started", "{lines:?}");
    assert_eq!(lines[0]["items"].as_u64(), Some(1), "{lines:?}");
    assert_eq!(lines[2]["event"], "restore_finished", "{lines:?}");
    assert_eq!(
        (lines[2]["done"].as_u64(), lines[2]["failed"].as_u64()),
        (Some(1), Some(0)),
        "{lines:?}"
    );
    let entries = of_kind(&lines, "restore_entry");
    assert_eq!(entries.len(), 1, "{lines:?}");
    assert_eq!(
        entries[0]["id"].as_str(),
        Some(back.entry.as_str()),
        "{lines:?}"
    );
    assert_eq!(
        entries[0]["dest"].as_str(),
        Some(back.target.as_str()),
        "{lines:?}"
    );
}

#[test]
fn resumed_run_events_carry_the_entry() {
    // 이어받은 실행은 백업을 다시 하지 않는다 — 항목 id 를 앞 시도의 백업 기록에서 읽어야 action 줄에 실린다.
    let lab = Lab::new("resumed_run_events_carry_the_entry");
    let (run_id, treated) = lab.treat_two();
    lab.stop_before_destroying(&run_id);
    for t in &treated {
        std::fs::write(&t.path, BODY).expect("대상을 되살리기");
    }
    let events = lab.path("resume.ndjson");
    let o = remedy(
        "ko",
        &[
            "resume",
            "--run",
            &run_id,
            "--yes",
            "--plugin",
            &lab.rule(),
            "--events",
            &events.to_string_lossy(),
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 1, "{}", o.text);
    let lines = ndjson(&events);
    assert_eq!(
        of_kind(&lines, "resumed").len(),
        1,
        "이어받지 않았다: {lines:?}"
    );
    let actions = of_kind(&lines, "action");
    for t in &treated {
        let hit: Vec<_> = actions
            .iter()
            .filter(|l| l["target"] == t.target.as_str())
            .collect();
        assert_eq!(hit.len(), 1, "{lines:?}");
        assert_eq!(
            hit[0]["entry"].as_str(),
            Some(t.entry.as_str()),
            "{lines:?}"
        );
    }
}

#[test]
fn restore_writes_no_events_before_restoring() {
    // run 과 같은 규칙 — 되돌리기에 들어가기 전에 끝난 호출은 이벤트 파일을 만들지도 비우지도 않는다. 호출마다 앞 회차의
    // 파일(그대로여야 한다)과 없는 자리(생기지 않아야 한다) 둘로 잰다.
    let lab = Lab::new("restore_writes_no_events_before_restoring");
    let (run_id, treated) = lab.treat_two();
    let stale_path = lab.path("stale.ndjson");
    let fresh_path = lab.path("fresh.ndjson");
    let stale = "stale\n";
    std::fs::write(&stale_path, stale).expect("앞 회차의 이벤트 파일");
    let state = lab.state();
    let bait = if cfg!(windows) {
        "C:\\Windows\\System32\\remedy-contract-events-must-not-write.dll"
    } else {
        "/etc/remedy-contract-events-must-not-write"
    };
    let (container, pass) = lab.seal_handed(&[(bait, b"bait")]);
    for events in [&stale_path, &fresh_path] {
        let ev = events.to_string_lossy().to_string();
        let preview = remedy(
            "ko",
            &[
                "restore",
                "--run",
                &run_id,
                "--events",
                &ev,
                "--state-dir",
                &state,
            ],
        );
        assert_eq!(preview.code, 2, "미리 보기: {}", preview.text);
        let list = remedy(
            "ko",
            &["restore", "--list", "--events", &ev, "--state-dir", &state],
        );
        assert_eq!(list.code, 0, "목록: {}", list.text);
        // 있는 항목과 함께 준 없는 항목 — 없는 것만 주면 고르는 검사가 없어도 '복원할 항목 없음' 4 가 된다.
        let unknown = remedy(
            "ko",
            &[
                "--status-file",
                &lab.st(),
                "restore",
                "--run",
                &run_id,
                "--entry",
                &treated[0].entry,
                "--entry",
                "no-such-entry",
                "--yes",
                "--events",
                &ev,
                "--state-dir",
                &state,
            ],
        );
        assert_ended(&unknown, &lab.status(), "bad_input", Some("unknown_entry"));
        let guard = remedy(
            "ko",
            &[
                "--status-file",
                &lab.st(),
                "restore",
                "--container",
                &container,
                "--passphrase-file",
                &pass,
                "--yes",
                "--events",
                &ev,
                "--state-dir",
                &state,
            ],
        );
        let wrote_bait = Path::new(bait).exists();
        if wrote_bait {
            let _ = std::fs::remove_file(bait);
        }
        assert!(!wrote_bait, "가드가 보호 경로에 썼다\n{}", guard.text);
        assert_ended(&guard, &lab.status(), "restore_blocked", Some("protected"));
    }
    assert_eq!(
        std::fs::read_to_string(&stale_path).ok().as_deref(),
        Some(stale),
        "되돌리기 전에 끝난 호출이 이벤트 파일을 비웠다"
    );
    assert!(
        !fresh_path.exists(),
        "되돌리기 전에 끝난 호출이 이벤트 파일을 만들었다"
    );
    for t in &treated {
        assert!(!t.path.exists(), "되돌리지 않을 호출이 되돌렸다");
    }
}

#[test]
fn restore_stopped_after_opening_events_leaves_only_the_start_line() {
    // 되돌리기에 들어가 이벤트 파일을 연 뒤, 끝나지 않은 회차를 닫으려는데 같은 상태 폴더를 다른 작업이 쥐었다(5). 그
    // 파일에는 restore_started 한 줄만 남고 항목은 하나도 쓰지 않았다.
    let lab = Lab::new("restore_stopped_after_opening_events_leaves_only_the_start_line");
    let (run_id, treated) = lab.treat_two();
    lab.stop_before_destroying(&run_id);
    let events = lab.path("restore.ndjson");
    let held = remedy_core::RunLock::acquire(&lab.path("state")).expect("잠금");
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "restore",
            "--run",
            &run_id,
            "--yes",
            "--events",
            &events.to_string_lossy(),
            "--state-dir",
            &lab.state(),
        ],
    );
    drop(held);
    assert_ended(&o, &lab.status(), "run_locked", Some("restore_close"));
    let lines = ndjson(&events);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["event"], "restore_started", "{lines:?}");
    assert_eq!(lines[0]["items"].as_u64(), Some(2), "{lines:?}");
    for t in &treated {
        assert!(!t.path.exists(), "항목을 썼다\n{}", o.text);
    }
}

#[test]
fn restore_events_inside_the_state_folder_is_four_and_touches_nothing() {
    // 이벤트 파일은 열 때 비운다 — 상태 폴더의 격리물이면 치료 전 원본의 하나뿐인 사본이, machine.key 면 그 폴더의 모든
    // 격리물을 여는 키가, 저널이면 그 회차의 기록이 0 바이트가 된다. 끝나지 않은 회차로 잰다 — 4 는 그 회차를 닫지도
    // 않는다(저널 그대로). 격리물을 다른 상태 폴더로 주어도(--container) 그 격리물이 놓인 상태 폴더는 같다.
    let lab = Lab::new("restore_events_inside_the_state_folder_is_four_and_touches_nothing");
    let (run_id, treated) = lab.treat_two();
    lab.stop_before_destroying(&run_id);
    let state = lab.path("state");
    let container = state.join("quarantine").join(format!("{run_id}.rq"));
    let journal = state.join("journal").join(format!("{run_id}.jsonl"));
    let key = state.join("machine.key");
    let fresh = state.join(".").join("new.ndjson");
    // 아직 없는 하위 폴더 아래 — 있는 폴더와 같은 꼴로 펴야 상태 폴더 안으로 읽힌다(Windows 의 `\\?\` 꼴).
    let deeper = state.join("newsub").join("ev.ndjson");
    let journal_before = std::fs::read(&journal).expect("저널");
    // 다른 상태 폴더(`elsewhere`)의 격리소에 놓인 격리물 — `--state-dir` 은 이 시험의 상태 폴더이고 그 회차의 기록도
    // 거기 있다.
    let (handed, pass) = lab.seal_handed(&[(&lab.s("put/x.bin"), b"x")]);
    lab.vouch_handed(&[&lab.s("put/x.bin")]);
    let elsewhere = lab.path("elsewhere");
    std::fs::create_dir_all(elsewhere.join("quarantine")).expect("다른 상태 폴더");
    std::fs::create_dir_all(elsewhere.join("journal")).expect("다른 상태 폴더의 저널 폴더");
    let moved = elsewhere.join("quarantine").join("handed.rq");
    std::fs::copy(&handed, &moved).expect("격리물 옮기기");
    let beside = elsewhere.join("beside.ndjson");
    // 격리소 밖에 둔 넘겨받은 격리물 — 상태 폴더는 `--state-dir` 하나뿐이다.
    let loose = lab.path("state").join("loose.ndjson");
    let by_run = |r: &str| vec!["--run".to_string(), r.to_string()];
    let cases: Vec<(&Path, Vec<String>)> = vec![
        (&container, by_run(&run_id)),
        (&key, by_run(&run_id)),
        (&journal, by_run(&run_id)),
        (&fresh, by_run(&run_id)),
        (&deeper, by_run(&run_id)),
        (
            &beside,
            vec![
                "--container".into(),
                moved.to_string_lossy().to_string(),
                "--passphrase-file".into(),
                pass.clone(),
            ],
        ),
        (
            &loose,
            vec![
                "--container".into(),
                handed.clone(),
                "--passphrase-file".into(),
                pass.clone(),
            ],
        ),
    ];
    for (events, pick) in cases {
        let before = std::fs::read(events).ok();
        let mut args: Vec<String> = vec![
            "--status-file".into(),
            lab.st(),
            "restore".into(),
            "--yes".into(),
            "--events".into(),
            events.to_string_lossy().to_string(),
            "--state-dir".into(),
            lab.state(),
        ];
        args.extend(pick);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let o = remedy("ko", &refs);
        assert_ended(
            &o,
            &lab.status(),
            "bad_arguments",
            Some("events_in_state_dir"),
        );
        assert_eq!(
            std::fs::read(events).ok(),
            before,
            "--events {} 를 건드렸다\n{}",
            events.display(),
            o.text
        );
    }
    assert_eq!(
        std::fs::read(&journal).ok(),
        Some(journal_before),
        "4 로 멈출 restore 가 회차를 닫았다"
    );
    for t in &treated {
        assert!(!t.path.exists(), "4 로 멈출 restore 가 되돌렸다");
    }
    assert!(
        !lab.path("put").join("x.bin").exists(),
        "4 로 멈출 restore 가 되돌렸다"
    );
}

#[test]
fn restore_events_on_a_file_it_reads_or_writes_is_four_and_touches_nothing() {
    // 상태 폴더 밖이어도 이 복원이 읽는 파일(넘겨받은 격리물 · 열쇠말 파일 · 조직 키 파일)이나 쓰는 자리(되돌릴 자리 —
    // 다른 꼴로 적은 같은 경로 포함)면 비우거나 덮어쓰게 된다.
    let lab = Lab::new("restore_events_on_a_file_it_reads_or_writes_is_four_and_touches_nothing");
    std::fs::create_dir_all(lab.path("put")).expect("되돌릴 폴더");
    let put = lab.path("put").join("x.bin");
    // cron 줄 항목의 자리는 `<파일>:<줄 번호>`, 파일 스트림은 `<파일>:<스트림>` 이다 — 쓰는 파일은 그 앞이다.
    let crontab = lab.path("put").join("tab");
    let host = lab.path("put").join("host.txt");
    std::fs::write(&crontab, b"* * * * * keep\n").expect("크론탭");
    std::fs::write(&host, b"host body\n").expect("스트림의 파일");
    let cron_at = format!("{}:2", crontab.to_string_lossy());
    let stream_at = format!("{}:s", host.to_string_lossy());
    let (handed, pass) = lab.seal_handed_as(&[
        (remedy_sdk::EntryKind::File, &put.to_string_lossy(), b"x"),
        (remedy_sdk::EntryKind::Cron, &cron_at, b"* * * * * back"),
        (remedy_sdk::EntryKind::FileStream, &stream_at, b"stream"),
    ]);
    lab.vouch_handed(&[&put.to_string_lossy(), &cron_at, &stream_at]);
    let org = lab.path("org.sk");
    std::fs::write(&org, [7u8; 32]).expect("조직 키 파일");
    let org_s = org.to_string_lossy().to_string();
    let put_other = lab
        .path("put")
        .join(".")
        .join("x.bin")
        .to_string_lossy()
        .to_string();
    let crontab_s = crontab.to_string_lossy().to_string();
    let host_s = host.to_string_lossy().to_string();
    let mut places = vec![
        handed.clone(),
        pass.clone(),
        org_s.clone(),
        put.to_string_lossy().to_string(),
        put_other,
        crontab_s,
        host_s,
    ];
    if cfg!(windows) {
        // Windows 는 대소문자를 가리지 않는다 — 대문자로 적은 같은 열쇠말 파일.
        places.push(pass.to_uppercase());
    }
    for events in places.iter().map(String::as_str) {
        let before = std::fs::read(events).ok();
        let o = remedy(
            "ko",
            &[
                "--status-file",
                &lab.st(),
                "restore",
                "--container",
                &handed,
                "--passphrase-file",
                &pass,
                "--org-key-file",
                &org_s,
                "--yes",
                "--events",
                events,
                "--state-dir",
                &lab.state(),
            ],
        );
        assert_ended(&o, &lab.status(), "bad_arguments", Some("events_same_file"));
        assert_eq!(
            std::fs::read(events).ok(),
            before,
            "--events {events} 를 건드렸다\n{}",
            o.text
        );
        assert!(!put.exists(), "4 로 멈출 restore 가 되돌렸다\n{}", o.text);
    }
}

/// **넘겨받은 격리물은 어느 종류도 제자리에 쓰지 않는다**(5) — 이 기계의 저널에 그 회차의 기록이 없으면 보호 경로가 아닌
/// 보통 파일도, cron 줄도, 파일 스트림도 막는다. 같은 항목을 `--extract-to` 로는 꺼낼 수 있다.
#[test]
fn restore_without_a_record_on_this_machine_is_held_back_for_every_kind() {
    let lab = Lab::new("restore_without_a_record_on_this_machine_is_held_back_for_every_kind");
    std::fs::create_dir_all(lab.path("put")).expect("되돌릴 폴더");
    let put = lab.path("put").join("x.bin");
    let crontab = lab.path("put").join("tab");
    let host = lab.path("put").join("host.txt");
    let kept: [(&Path, &[u8]); 2] = [(&crontab, b"* * * * * keep\n"), (&host, b"host body\n")];
    for (path, body) in kept {
        std::fs::write(path, body).expect("있던 파일");
    }
    let cron_at = format!("{}:2", crontab.to_string_lossy());
    let stream_at = format!("{}:s", host.to_string_lossy());
    let (handed, pass) = lab.seal_handed_as(&[
        (remedy_sdk::EntryKind::File, &put.to_string_lossy(), b"x"),
        (remedy_sdk::EntryKind::Cron, &cron_at, b"* * * * * back"),
        (remedy_sdk::EntryKind::FileStream, &stream_at, b"stream"),
    ]);
    let out = lab.s("out");
    let with = |extra: &[&str]| {
        let (st, state) = (lab.st(), lab.state());
        let mut args = vec![
            "--status-file",
            &st,
            "restore",
            "--container",
            &handed,
            "--passphrase-file",
            &pass,
            "--yes",
            "--state-dir",
            &state,
        ];
        args.extend(extra);
        remedy("ko", &args)
    };
    for entry in ["e0", "e1", "e2"] {
        let o = with(&["--entry", entry]);
        assert_ended(&o, &lab.status(), "restore_blocked", Some("protected"));
        assert!(!put.exists(), "{entry}: 제자리에 썼다\n{}", o.text);
        for (path, body) in kept {
            assert_eq!(
                std::fs::read(path).ok().as_deref(),
                Some(body),
                "{entry}: {} 를 건드렸다\n{}",
                path.display(),
                o.text
            );
        }
    }
    let o = with(&["--entry", "e0", "--extract-to", &out]);
    assert_eq!(o.code, 0, "{}", o.text);
    assert_eq!(std::fs::read_dir(&out).expect("꺼낸 폴더").count(), 1);
    assert!(!put.exists(), "꺼내기가 제자리에 썼다\n{}", o.text);
}

#[test]
fn restore_unknown_entry_is_four_and_restores_nothing() {
    // 1.37.0 까지 격리물에 없는 --entry 는 건너뛰고 나머지만 되돌렸다(0) — 준 항목을 모두 되돌린 것으로 읽혔다.
    let lab = Lab::new("restore_unknown_entry_is_four_and_restores_nothing");
    let (run_id, treated) = lab.treat_two();
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "restore",
            "--run",
            &run_id,
            "--entry",
            &treated[0].entry,
            "--entry",
            "no-such-entry",
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    let v = assert_ended(&o, &lab.status(), "bad_input", Some("unknown_entry"));
    assert_eq!(run_id_in(&v), Some(run_id.as_str()), "run_id: {v}");
    // 미리 보기(--yes 없음)도 같은 4 다 — 목록을 세우는 단계에서 본다.
    let preview = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "restore",
            "--run",
            &run_id,
            "--entry",
            "no-such-entry",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_ended(&preview, &lab.status(), "bad_input", Some("unknown_entry"));
    for t in &treated {
        assert!(
            !t.path.exists(),
            "없는 항목이 섞인 restore 가 되돌렸다\n{}",
            o.text
        );
    }
}

#[test]
fn restore_events_dest_is_the_extracted_place() {
    // --extract-to 면 restore_entry.dest 는 원래 자리가 아니라 꺼낸 자리다 — 그 자리에 그 바이트가 있다.
    let lab = Lab::new("restore_events_dest_is_the_extracted_place");
    let origin = lab.path("orig").join("y.bin");
    let (handed, pass) = lab.seal_handed(&[(&origin.to_string_lossy(), b"y-bytes")]);
    let out = lab.path("out");
    // 꺼낼 폴더 자체를 이벤트 파일로 주면 받지 않는다 — 그 자리에 파일을 만들면 꺼내기가 막힌다.
    let on_out = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "restore",
            "--container",
            &handed,
            "--passphrase-file",
            &pass,
            "--extract-to",
            &out.to_string_lossy(),
            "--yes",
            "--events",
            &out.to_string_lossy(),
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_ended(
        &on_out,
        &lab.status(),
        "bad_arguments",
        Some("events_same_file"),
    );
    assert!(
        !out.exists(),
        "꺼낼 폴더 자리에 무언가를 만들었다\n{}",
        on_out.text
    );
    let events = lab.path("restore.ndjson");
    let o = remedy(
        "ko",
        &[
            "restore",
            "--container",
            &handed,
            "--passphrase-file",
            &pass,
            "--extract-to",
            &out.to_string_lossy(),
            "--yes",
            "--events",
            &events.to_string_lossy(),
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 0, "{}", o.text);
    assert!(!origin.exists(), "꺼내기가 원래 자리에 썼다\n{}", o.text);
    let lines = ndjson(&events);
    let entries = of_kind(&lines, "restore_entry");
    assert_eq!(entries.len(), 1, "{lines:?}");
    assert_eq!(entries[0]["outcome"], "done", "{lines:?}");
    let dest = entries[0]["dest"].as_str().expect("dest");
    assert_ne!(dest, origin.to_string_lossy(), "{lines:?}");
    assert_eq!(
        std::fs::read(dest).ok().as_deref(),
        Some(&b"y-bytes"[..]),
        "dest 에 꺼낸 바이트가 없다: {lines:?}"
    );
}

#[test]
fn failed_restore_entry_is_three_and_counted_in_events() {
    // 항목 하나를 쓰지 못한다 — 되돌릴 자리의 부모가 폴더가 아니라 보통 파일이다. 나머지는 되돌리고 3 이다.
    let lab = Lab::new("failed_restore_entry_is_three_and_counted_in_events");
    std::fs::create_dir_all(lab.path("put")).expect("되돌릴 폴더");
    std::fs::write(lab.path("blocker"), b"not a folder\n").expect("막는 파일");
    let ok = lab.s("put/ok.bin");
    let bad = lab
        .path("blocker")
        .join("inner.bin")
        .to_string_lossy()
        .to_string();
    let (container, pass) = lab.seal_handed(&[(ok.as_str(), b"ok"), (bad.as_str(), b"bad")]);
    lab.vouch_handed(&[&ok, &bad]);
    let events = lab.path("restore.ndjson");
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "restore",
            "--container",
            &container,
            "--passphrase-file",
            &pass,
            "--yes",
            "--events",
            &events.to_string_lossy(),
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_ended(&o, &lab.status(), "partial", None);
    assert_eq!(ndjson(&events).len(), 4, "시작 · 항목 둘 · 끝");
    assert_eq!(
        std::fs::read(&ok).ok().as_deref(),
        Some(&b"ok"[..]),
        "{}",
        o.text
    );
    let lines = ndjson(&events);
    assert_eq!(lines[0]["event"], "restore_started", "{lines:?}");
    assert_eq!(lines[0]["run_id"], "run-handed-over", "{lines:?}");
    assert_eq!(lines[0]["items"].as_u64(), Some(2), "{lines:?}");
    let entries = of_kind(&lines, "restore_entry");
    let outcome_of = |dest: &str| -> Vec<&serde_json::Value> {
        entries
            .iter()
            .filter(|e| e["dest"] == dest)
            .copied()
            .collect()
    };
    let (done, failed) = (outcome_of(&ok), outcome_of(&bad));
    assert_eq!((done.len(), failed.len()), (1, 1), "{lines:?}");
    assert_eq!(done[0]["outcome"], "done", "{lines:?}");
    assert!(done[0].get("error").is_none(), "{lines:?}");
    assert_eq!(failed[0]["outcome"], "failed", "{lines:?}");
    assert!(
        failed[0]["error"].as_str().is_some_and(|e| !e.is_empty()),
        "{lines:?}"
    );
    let last = lines.last().expect("끝 줄");
    assert_eq!(last["event"], "restore_finished", "{lines:?}");
    assert_eq!(
        (last["done"].as_u64(), last["failed"].as_u64()),
        (Some(1), Some(1)),
        "{lines:?}"
    );
}

#[test]
fn run_id_outside_name_shape_is_usage_error_and_touches_nothing() {
    // `--run` 은 상태 폴더 안의 파일 이름이 된다(격리 파일 · 계획 · 회차 로그 · 재평가 기록). 1.37.0 까지 restore ·
    // verify 는 꼴을 보지 않아, `..` · 절대 경로로 상태 폴더 밖의 격리 파일을 이 폴더의 기록으로 되돌리고(0) 밖의 계획을
    // 치료 전 증거로 읽고 밖에 회차 로그 · 재평가 기록을 썼다. resume 은 1.29.0 부터 같은 검사로 4 다.
    let lab = Lab::new("run_id_outside_name_shape_is_usage_error_and_touches_nothing");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let state = lab.state();
    let run_id = lab.treat(&rule, &target);
    // 그 회차의 격리 파일과 계획을 상태 폴더 밖에 복사해 둔다 — 꼴 밖 값이 가리킬 자리다.
    let elsewhere = lab.path("elsewhere");
    std::fs::create_dir_all(&elsewhere).expect("밖 폴더");
    std::fs::copy(
        lab.path("state")
            .join("quarantine")
            .join(format!("{run_id}.rq")),
        elsewhere.join("esc.rq"),
    )
    .expect("격리 파일 복사");
    std::fs::copy(
        lab.path("treat-out").join("plan.json"),
        elsewhere.join("esc.json"),
    )
    .expect("계획 복사");
    let shapes = [
        // `<상태>/<하위 폴더>/` 에서 둘 올라가 밖으로
        "../../elsewhere/esc".to_string(),
        elsewhere.join("esc").to_string_lossy().to_string(),
        // 이름 꼴 밖(빈칸 · 한글 · 65자) — 고치기 전에도 회차를 찾지 못해 4 였다. 규칙을 함께 묶는다.
        "a b".to_string(),
        "가".to_string(),
        "r".repeat(65),
    ];
    for bad in &shapes {
        let calls: [Vec<&str>; 4] = [
            vec![
                "restore",
                "--run",
                bad.as_str(),
                "--yes",
                "--state-dir",
                state.as_str(),
            ],
            // 목록은 `--run` 을 읽지 않지만 꼴 밖 값을 받아들인 것으로 읽히지 않게 4 다(`--dry-run` 과 같은 차례).
            vec![
                "restore",
                "--list",
                "--run",
                bad.as_str(),
                "--state-dir",
                state.as_str(),
            ],
            vec![
                "verify",
                "--plugin",
                rule.as_str(),
                "--run",
                bad.as_str(),
                "--state-dir",
                state.as_str(),
            ],
            vec![
                "resume",
                "--run",
                bad.as_str(),
                "--yes",
                "--plugin",
                rule.as_str(),
                "--state-dir",
                state.as_str(),
            ],
        ];
        for args in &calls {
            let o = remedy("ko", args);
            assert_eq!(o.code, 4, "{args:?}: {}", o.text);
            assert!(
                !target.exists(),
                "{args:?} 가 치료한 대상을 되돌렸다\n{}",
                o.text
            );
        }
    }
    for name in ["esc.log", "esc.jsonl"] {
        assert!(
            !elsewhere.join(name).exists(),
            "상태 폴더 밖에 {name} 을 썼다"
        );
    }
    // 대조 — 엔진이 지은 회차 번호는 그대로 받는다(미리 보기 2).
    let o = remedy("ko", &["restore", "--run", &run_id, "--state-dir", &state]);
    assert_eq!(o.code, 2, "대조 restore --run: {}", o.text);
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

#[test]
fn resume_events_over_several_unfinished_runs_is_usage_error() {
    // `--events` 는 한 회차의 줄만 담는다. 1.37.0 까지 `--run` 없는 resume 은 끝나지 않은 회차 여럿을 차례로 이으며
    // 회차마다 이벤트 파일을 새로 써, 4 · 5 로 멈춘 종료 아래에 앞 회차의 `finished` 가 남을 수 있었다. 끝나지 않은
    // 회차 둘(X · Y — 백업을 마치고 파괴를 적기 전에 멈춘 꼴)을 세운다. 모든 호출에 --plugin 을 준다 — 읽기 상한을
    // 세우지 못한 5 가 끼지 않게.
    let lab = Lab::new("resume_events_over_several_unfinished_runs_is_usage_error");
    let rule = lab.rule();
    let state = lab.state();
    let x_target = lab.infected_tree();
    let x = lab.treat_into(&rule, &x_target, "out-x");
    lab.stop_before_destroying(&x);
    let app = lab.path("tree").join("app");
    let y_target = app.join("y.evil");
    std::fs::write(&y_target, BODY).expect("Y 대상");
    let y = lab.treat_into(&rule, &y_target, "out-y");
    lab.stop_before_destroying(&y);
    // 둘 다 아직 지우지 않은 상태로 둔다.
    std::fs::write(&x_target, BODY).expect("X 대상");
    std::fs::write(&y_target, BODY).expect("Y 대상");
    let journal = |id: &str| {
        let p = lab
            .path("state")
            .join("journal")
            .join(format!("{id}.jsonl"));
        std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    };
    let (xj, yj) = (journal(&x), journal(&y));

    // `--yes` · `--dry-run` · 표준 출력(`-`)과 상관없이 첫 계획을 읽기 전에 4 다.
    let ev = lab.s("events.ndjson");
    for extra in [
        &["--yes", "--events", ev.as_str()][..],
        &["--dry-run", "--events", ev.as_str()][..],
        &["--yes", "--events", "-"][..],
    ] {
        let mut args = vec![
            "resume",
            "--plugin",
            rule.as_str(),
            "--state-dir",
            state.as_str(),
        ];
        args.extend_from_slice(extra);
        let o = remedy("ko", &args);
        assert_eq!(o.code, 4, "{extra:?}: {}", o.text);
        assert!(
            lab.intact(&x_target) && lab.intact(&y_target),
            "{extra:?} 가 대상을 바꿨다\n{}",
            o.text
        );
        assert!(
            journal(&x) == xj && journal(&y) == yj,
            "{extra:?} 가 저널에 썼다\n{}",
            o.text
        );
        assert!(
            !lab.path("events.ndjson").exists(),
            "{extra:?} 가 이벤트 파일을 만들었다\n{}",
            o.text
        );
    }

    // 대조 1 — `--events` 없이는 전처럼 모두 잇는다(종료는 가장 큰 번호).
    let o = remedy(
        "ko",
        &["resume", "--yes", "--plugin", &rule, "--state-dir", &state],
    );
    assert_eq!(o.code, 1, "--events 없는 resume: {}", o.text);
    assert!(
        !x_target.exists() && !y_target.exists(),
        "--events 없는 resume 이 두 회차를 다 잇지 않았다\n{}",
        o.text
    );

    // 대조 2 — 끝나지 않은 회차가 하나면 `--events` 와 함께 잇고, 파일의 마지막 줄은 finished 다.
    let w_target = app.join("w.evil");
    std::fs::write(&w_target, BODY).expect("W 대상");
    let w = lab.treat_into(&rule, &w_target, "out-w");
    lab.stop_before_destroying(&w);
    std::fs::write(&w_target, BODY).expect("W 대상");
    let ev_w = lab.s("events-w.ndjson");
    let o = remedy(
        "ko",
        &[
            "resume",
            "--yes",
            "--events",
            &ev_w,
            "--plugin",
            &rule,
            "--state-dir",
            &state,
        ],
    );
    assert_eq!(o.code, 1, "회차 하나 + --events: {}", o.text);
    assert!(!w_target.exists(), "남은 회차를 잇지 않았다\n{}", o.text);
    let text = std::fs::read_to_string(&ev_w).expect("이벤트 파일");
    let last = text
        .lines()
        .rfind(|l| !l.trim().is_empty())
        .unwrap_or_else(|| panic!("이벤트 줄이 없다\n{}", o.text));
    let last: serde_json::Value =
        serde_json::from_str(last).unwrap_or_else(|e| panic!("NDJSON 이 아니다: {last}: {e}"));
    assert_eq!(last["event"], "finished", "끝 줄: {text}");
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

/// 신뢰 루트 자리의 **없는** 인증서 — 손 계획의 대상이다. `cert_store.remove` 는 그 자리의 것만 지우므로 다른 곳을 가리키는
/// 계획은 무인 가드에 닿기 전에 G6 로 끝난다. 없는 것이라 이 기계의 신뢰 저장소에서 지워질 것이 없다.
#[cfg(windows)]
const ABSENT_ROOT_CERTIFICATE: &str = r"HKLM\SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates\0000000000000000000000000000000000000000";
#[cfg(not(windows))]
const ABSENT_ROOT_CERTIFICATE: &str = "/usr/local/share/ca-certificates/remedy-contract-absent.crt";

#[test]
fn unattended_certificate_removal_is_five_and_changes_nothing() {
    // 손 계획 — 신뢰 루트 인증서 제거(`cert_store.remove`) 하나이고, 사람이 볼 메모(`user_impact`)는 없다(Op 으로 가르므로
    // 고친 계획도 걸린다). 대상은 신뢰 루트 자리의 없는 인증서다([`ABSENT_ROOT_CERTIFICATE`]). 고치기 전 엔진도
    // 없는 대상의 백업이 실패해 5 로 끝날 수 있으므로, 이벤트 파일을 열기 전에 멈췄는지(이벤트 파일 · 저널 · 저장 계획 ·
    // 봉인 키 · 격리소 없음)를 함께 본다.
    let lab = Lab::new("unattended_certificate_removal_is_five_and_changes_nothing");
    let plan = serde_json::json!({
        "schema_version": 1, "kind": "remedy.plan", "run_id": "run-cert",
        "created": "2026-12-14T00:00:00Z",
        "host": { "hostname": "h", "os": std::env::consts::OS, "version": "1", "arch": "amd64" },
        "core": { "version": VERSION, "build": "contract" }, "plugins": [],
        "actions": [{
            "seq": 1, "op": "cert_store.remove", "target": ABSENT_ROOT_CERTIFICATE,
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

// ─────────────────────────────────────── 상태 파일(`--status-file`)과 종료 원인
//
// `--status-file <파일>` 은 이 호출의 끝(번호 · 원인 · 다룬 회차)을 JSON 한 줄로 남긴다(문서 §4 *상태 파일*). 원인의
// 이름과 번호, 번호의 이름은 시험이 지어내지 않고 문서의 `reasons` · `exit-codes` 블록에서 읽는다 — 블록에 없는 원인을
// 기대하면 실패한다. 원인마다 `reason_<원인>` 시험이 하나다(패닉의 `crashed` 만 `status_file_on_a_panic_is_seven_crashed`).
// 개발 빌드로 일으킬 수 없는 원인(§8 의 *계약 시험이 없는 원인*)은 단위 시험이 잰다.

/// 상태 파일의 칸 — 이 밖의 칸은 없다(문서 §4 *상태 파일*).
const STATUS_FIELDS: [&str; 5] = ["code", "name", "reason", "detail", "run_id"];

impl Lab {
    /// 이 시험의 상태 파일 자리.
    fn status(&self) -> PathBuf {
        self.path("status.json")
    }

    /// [`Lab::status`] 의 글.
    fn st(&self) -> String {
        self.status().to_string_lossy().to_string()
    }

    /// [`Lab::rule`] 과 같되 판정이 두 증거(`.evil` 과 `.mark`)를 함께 요구하고 치료는 `.evil` 만 지우는 룰을 `two.yaml`
    /// 에 쓴다 — 치료 뒤 한쪽 증거만 남는 꼴(`verify` 의 3)을 만든다.
    fn rule_needing_two(&self) -> String {
        let p = self.rule_at("two.yaml", "1.0.0");
        let text = std::fs::read_to_string(&p).expect("룰");
        let changed = text
            .replace(
                "verdict:",
                "  - id: mark\n    subject: file\n    where:\n      - { field: path, op: ends_with, value: '.mark' }\nverdict:",
            )
            .replace("require: 'junk'", "require: 'junk and mark'");
        assert!(
            changed.contains("require: 'junk and mark'") && changed.contains("id: mark"),
            "판정 줄을 바꾸지 못했다: {changed}"
        );
        std::fs::write(&p, changed).expect("룰");
        p
    }
}

/// 계약 문서 `reasons` 블록의 그 원인 — (번호, 그 번호의 `exit-codes` 블록 이름). 블록에 없으면 실패한다.
fn documented_reason(reason: &str) -> (i64, String) {
    let rows = contract_rows("reasons");
    let row = rows
        .iter()
        .find(|r| r.first().is_some_and(|c| c == reason))
        .unwrap_or_else(|| panic!("계약 문서 reasons 블록에 원인 {reason} 이 없다"));
    let code: i64 = row
        .get(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or_else(|| panic!("reasons 블록의 {reason} 줄에 번호가 없다: {row:?}"));
    let name = contract_rows("exit-codes")
        .into_iter()
        .find(|r| r.first().is_some_and(|c| c == &code.to_string()))
        .and_then(|r| r.get(1).cloned())
        .unwrap_or_else(|| panic!("exit-codes 블록에 번호 {code} 가 없다"));
    (code, name)
}

/// 상태 파일을 읽고 **꼴**을 본다 — 줄바꿈 하나로 끝나는 JSON 한 줄이고, 칸은 [`STATUS_FIELDS`] 뿐이며 `code` · `name` ·
/// `reason` 이 있다. `reason` 은 `reasons` 블록의 원인이고 `code` · `name` 은 그 원인의 번호 · 이름이다. `detail` 은 기계
/// 낱말(`^[a-z0-9_]+$`), `run_id` 는 비지 않은 글이다. 없으면 실패한다.
fn status_of(p: &Path) -> serde_json::Value {
    let text = std::fs::read_to_string(p)
        .unwrap_or_else(|e| panic!("상태 파일이 없다: {}: {e}", p.display()));
    let line = text
        .strip_suffix('\n')
        .unwrap_or_else(|| panic!("상태 파일이 줄바꿈으로 끝나지 않는다: {text:?}"));
    assert!(
        !line.contains(['\n', '\r']) && line.trim() == line,
        "상태 파일이 JSON 한 줄이 아니다: {text:?}"
    );
    let v: serde_json::Value = serde_json::from_str(line)
        .unwrap_or_else(|e| panic!("상태 파일이 JSON 이 아니다: {e}: {text:?}"));
    let fields = v
        .as_object()
        .unwrap_or_else(|| panic!("상태 파일이 JSON 객체가 아니다: {v}"));
    for key in fields.keys() {
        assert!(
            STATUS_FIELDS.contains(&key.as_str()),
            "상태 파일에 문서에 없는 칸 {key} 이 있다: {v}"
        );
    }
    let reason = v["reason"]
        .as_str()
        .unwrap_or_else(|| panic!("reason 이 글이 아니다: {v}"));
    let (code, name) = documented_reason(reason);
    assert_eq!(
        v["code"].as_i64(),
        Some(code),
        "code 가 원인 {reason} 의 번호가 아니다: {v}"
    );
    assert_eq!(
        v["name"].as_str(),
        Some(name.as_str()),
        "name 이 번호 {code} 의 이름이 아니다: {v}"
    );
    if let Some(d) = v.get("detail") {
        let d = d
            .as_str()
            .unwrap_or_else(|| panic!("detail 이 글이 아니다: {v}"));
        assert!(
            !d.is_empty()
                && d.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "detail 이 기계 낱말이 아니다: {v}"
        );
    }
    if let Some(r) = v.get("run_id") {
        assert!(
            r.as_str().is_some_and(|r| !r.is_empty()),
            "run_id 가 비지 않은 글이 아니다: {v}"
        );
    }
    v
}

/// 이 실행이 원인 `reason` 으로 끝났다 — 종료 코드와 상태 파일의 `code` · `name` · `reason` 이 `reasons` 블록의 그
/// 원인이고, `detail` 이 그 값이다(`None` 이면 칸이 없다). 읽은 상태 파일은 지운다 — 다음 실행이 그 파일을 쓰지 않으면
/// 다음 단정이 '없다' 로 실패하게. 읽은 값을 돌려준다(`run_id` 를 볼 때).
fn assert_ended(o: &Out, status: &Path, reason: &str, detail: Option<&str>) -> serde_json::Value {
    let (code, _) = documented_reason(reason);
    assert_eq!(
        i64::from(o.code),
        code,
        "종료 코드가 원인 {reason} 의 번호가 아니다\n{}",
        o.text
    );
    let v = status_of(status);
    assert_eq!(
        v["reason"].as_str(),
        Some(reason),
        "상태 파일의 원인: {v}\n{}",
        o.text
    );
    assert_eq!(
        v.get("detail").and_then(|d| d.as_str()),
        detail,
        "상태 파일의 detail: {v}\n{}",
        o.text
    );
    std::fs::remove_file(status).expect("읽은 상태 파일 지우기");
    v
}

/// 상태 파일의 `run_id` — 칸이 없으면 `None`.
fn run_id_in(v: &serde_json::Value) -> Option<&str> {
    v.get("run_id").and_then(|r| r.as_str())
}

#[test]
fn reason_done() {
    // 0 — 다 본 깨끗한 검사는 그 검사 회차(결과 파일의 run_id)를 싣는다. `--version` 은 갈래 `version` 이고 회차가 없다.
    let lab = Lab::new("reason_done");
    lab.clean_tree();
    let (rule, st) = (lab.rule(), lab.st());
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &st,
            "scan",
            "--plugin",
            &rule,
            "--out-dir",
            &lab.s("out"),
            "--state-dir",
            &lab.state(),
        ],
    );
    let v = assert_ended(&o, &lab.status(), "done", None);
    let scan_run = run_id_of(&lab.path("out").join("scan.json"));
    assert_eq!(run_id_in(&v), Some(scan_run.as_str()), "run_id: {v}");

    let o = remedy("ko", &["--status-file", &st, "--version"]);
    let v = assert_ended(&o, &lab.status(), "done", Some("version"));
    assert_eq!(run_id_in(&v), None, "--version 이 회차를 실었다: {v}");
}

#[test]
fn reason_treated() {
    // 1 — 계획대로 다 수행했다. 다시 시작할 일이 없고 결과 파일을 썼으니 갈래가 없다. 회차는 그 치료의 것이다.
    let lab = Lab::new("reason_treated");
    let target = lab.infected_tree();
    let (rule, st) = (lab.rule(), lab.st());
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &st,
            "run",
            "--plugin",
            &rule,
            "--yes",
            "--out-dir",
            &lab.s("out"),
            "--state-dir",
            &lab.state(),
        ],
    );
    let v = assert_ended(&o, &lab.status(), "treated", None);
    assert!(!target.exists(), "치료했는데 대상이 남았다\n{}", o.text);
    let treated_run = run_id_of(&lab.path("out").join("result.json"));
    assert_eq!(run_id_in(&v), Some(treated_run.as_str()), "run_id: {v}");
}

#[test]
fn reason_found() {
    // 2 — 찾았는데 검사는 바꾸지 않는 길이다.
    let lab = Lab::new("reason_found");
    let target = lab.infected_tree();
    let (rule, st) = (lab.rule(), lab.st());
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &st,
            "scan",
            "--plugin",
            &rule,
            "--out-dir",
            &lab.s("out"),
            "--state-dir",
            &lab.state(),
        ],
    );
    let v = assert_ended(&o, &lab.status(), "found", None);
    assert!(lab.intact(&target), "검사가 대상을 바꿨다\n{}", o.text);
    let scan_run = run_id_of(&lab.path("out").join("scan.json"));
    assert_eq!(run_id_in(&v), Some(scan_run.as_str()), "run_id: {v}");
}

#[test]
fn reason_dry_run() {
    // 2 — `--dry-run` 이라 바꾸지 않았다(`--yes` 가 함께여도).
    let lab = Lab::new("reason_dry_run");
    let target = lab.infected_tree();
    let (rule, st) = (lab.rule(), lab.st());
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &st,
            "run",
            "--plugin",
            &rule,
            "--dry-run",
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    let v = assert_ended(&o, &lab.status(), "dry_run", None);
    assert!(run_id_in(&v).is_some(), "검사 회차가 없다: {v}");
    assert!(
        lab.intact(&target),
        "--dry-run 이 대상을 바꿨다\n{}",
        o.text
    );
}

#[test]
fn reason_not_approved() {
    // 2 — 승인이 없어 바꾸지 않았다. 갈래가 까닭이다: 터미널이 아닌데 `--yes` 가 없다(`no_terminal`) · `restore` 를
    // `--yes` 없이 불러 목록만 보였다(`list_only` — 회차는 `--run` 의 것).
    let lab = Lab::new("reason_not_approved");
    let target = lab.infected_tree();
    let (rule, st, state) = (lab.rule(), lab.st(), lab.state());
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &st,
            "run",
            "--plugin",
            &rule,
            "--state-dir",
            &state,
        ],
    );
    let v = assert_ended(&o, &lab.status(), "not_approved", Some("no_terminal"));
    assert!(run_id_in(&v).is_some(), "검사 회차가 없다: {v}");
    assert!(lab.intact(&target), "승인 없이 대상이 바뀌었다\n{}", o.text);

    let run_id = lab.treat(&rule, &target);
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &st,
            "restore",
            "--run",
            &run_id,
            "--state-dir",
            &state,
        ],
    );
    let v = assert_ended(&o, &lab.status(), "not_approved", Some("list_only"));
    assert_eq!(run_id_in(&v), Some(run_id.as_str()), "run_id: {v}");
    assert!(!target.exists(), "--yes 없이 되돌렸다\n{}", o.text);
}

#[test]
fn reason_partial() {
    // 3 — 일부만 됐다. `verify` 가 판정은 서지 않지만 치료 전 증거가 남은 것을 본 꼴(`evidence_remains`)로 일으킨다:
    // 판정이 두 증거를 함께 요구하는 룰로 한쪽(`.evil`)만 치료한 뒤, 다른 쪽(`.mark`)은 사라지고 치료한 쪽이 되살아났다.
    // 회차는 `--run` 의 것이다. `verify` 는 판정을 냈으므로 재부팅 뒤 재평가 예약을 지운다 — 이 기계의 예약 대신 표지
    // 파일로 받는다.
    let lab = Lab::new("reason_partial");
    let target = lab.infected_tree();
    let mark = lab.path("tree").join("app").join("x.mark");
    std::fs::write(&mark, b"mark\n").expect("둘째 증거");
    let rule = lab.rule_needing_two();
    let run_id = lab.treat(&rule, &target);
    std::fs::remove_file(&mark).expect("둘째 증거 지우기");
    std::fs::write(&target, BODY).expect("치료한 증거를 되살리기");
    let mark_s = lab.clear_mark().to_string_lossy().to_string();
    let env = [
        ("REMEDY_ELEVATION", "yes"),
        ("REMEDY_TEST_CLEAR_MARK", mark_s.as_str()),
    ];
    let o = remedy_env(
        &env,
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "verify",
            "--run",
            &run_id,
            "--plugin",
            &rule,
            "--state-dir",
            &lab.state(),
        ],
    );
    let v = assert_ended(&o, &lab.status(), "partial", Some("evidence_remains"));
    assert_eq!(run_id_in(&v), Some(run_id.as_str()), "run_id: {v}");
}

#[test]
fn reason_bad_arguments() {
    // 4 — 명령줄 자체가 틀렸다. 갈래가 무엇이 틀렸는지다: 모르는 옵션(`unknown_option`) · 명령 없이 상태 파일만 줌
    // (`no_command` — 메뉴를 열지 않는다). 둘 다 검사 전이라 회차가 없다.
    let lab = Lab::new("reason_bad_arguments");
    let target = lab.infected_tree();
    let (rule, st) = (lab.rule(), lab.st());
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &st,
            "run",
            "--plugin",
            &rule,
            "--yes",
            "--state-dir",
            &lab.state(),
            "--nope",
        ],
    );
    let v = assert_ended(&o, &lab.status(), "bad_arguments", Some("unknown_option"));
    assert_eq!(run_id_in(&v), None, "검사 전인데 회차를 실었다: {v}");
    assert!(lab.intact(&target), "모르는 옵션의 치료가 대상을 바꿨다");

    let o = remedy("ko", &["--status-file", &st]);
    let v = assert_ended(&o, &lab.status(), "bad_arguments", Some("no_command"));
    assert_eq!(run_id_in(&v), None, "명령이 없는데 회차를 실었다: {v}");
}

#[test]
fn reason_bad_input() {
    // 4 — 가리킨 파일을 쓸 수 없다(룰 · 회차 밖) — 여기서는 없는 `--config`. 검사 전이라 결과 폴더도 회차도 없다.
    let lab = Lab::new("reason_bad_input");
    lab.clean_tree();
    let (rule, st) = (lab.rule(), lab.st());
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &st,
            "scan",
            "--plugin",
            &rule,
            "--config",
            &lab.s("absent.yaml"),
            "--out-dir",
            &lab.s("out"),
            "--state-dir",
            &lab.state(),
        ],
    );
    let v = assert_ended(&o, &lab.status(), "bad_input", Some("config"));
    assert_eq!(run_id_in(&v), None, "검사 전인데 회차를 실었다: {v}");
    assert!(
        !lab.path("out").exists(),
        "검사 전에 끝났는데 결과 폴더가 생겼다"
    );
}

#[test]
fn reason_rule_unusable() {
    // 4 — 준 룰을 이 엔진 · 이 기계에서 돌릴 수 없다. 갈래가 까닭이다: 없는 경로(`not_found`) · 엔진보다 높은
    // `min_core`(`engine_too_old` — 이 엔진이 모르는 칸을 써 해석이 실패해도 같다. `min_core` 가 높지 않으면 그 칸은
    // 룰의 결함 `manifest_invalid`) · 이 기계의 OS 가 없는 `platforms`(`other_os`).
    let lab = Lab::new("reason_rule_unusable");
    let target = lab.infected_tree();
    let st = lab.st();
    let newer = lab.rule_at("newer.yaml", &next_major());
    let with_field = |file: &str, min_core: &str| {
        let p = lab.rule_at(file, min_core);
        let text = std::fs::read_to_string(&p).expect("룰");
        std::fs::write(&p, format!("{text}future_field: 1\n")).expect("룰");
        p
    };
    let newer_field = with_field("newer-field.yaml", &next_major());
    let odd_field = with_field("odd-field.yaml", "1.0.0");
    let other = lab.rule_on(
        "other.yaml",
        if cfg!(windows) {
            "[linux]"
        } else {
            "[windows]"
        },
    );
    for (rule, detail) in [
        (lab.s("absent/plugin.yaml"), "not_found"),
        (newer, "engine_too_old"),
        (newer_field, "engine_too_old"),
        (odd_field, "manifest_invalid"),
        (other, "other_os"),
    ] {
        let o = remedy(
            "ko",
            &[
                "--status-file",
                &st,
                "run",
                "--plugin",
                &rule,
                "--yes",
                "--state-dir",
                &lab.state(),
            ],
        );
        assert_ended(&o, &lab.status(), "rule_unusable", Some(detail));
        assert!(
            lab.intact(&target),
            "{detail}: 돌 수 없는 룰이 대상을 바꿨다\n{}",
            o.text
        );
    }
}

#[test]
fn reason_run_not_found() {
    // 4 — `--run` 회차의 기록이 이 상태 폴더에 없거나 깨졌다. 갈래가 그 기록이다: `verify` 의 저장된 계획
    // (`saved_plan_missing`) · `restore` 의 격리물(`no_quarantine` · 깨졌으면 `container_corrupt`). 회차는 `--run` 으로
    // 준 값이다.
    let lab = Lab::new("reason_run_not_found");
    let target = lab.infected_tree();
    let (rule, st, state) = (lab.rule(), lab.st(), lab.state());
    let mark_s = lab.clear_mark().to_string_lossy().to_string();
    let env = [
        ("REMEDY_ELEVATION", "yes"),
        ("REMEDY_TEST_CLEAR_MARK", mark_s.as_str()),
    ];
    let o = remedy_env(
        &env,
        "ko",
        &[
            "--status-file",
            &st,
            "verify",
            "--plugin",
            &rule,
            "--run",
            "run-none",
            "--state-dir",
            &state,
        ],
    );
    let v = assert_ended(
        &o,
        &lab.status(),
        "run_not_found",
        Some("saved_plan_missing"),
    );
    assert_eq!(run_id_in(&v), Some("run-none"), "run_id: {v}");

    let run_id = lab.treat(&rule, &target);
    let unknown = format!("{run_id}-absent");
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &st,
            "restore",
            "--run",
            &unknown,
            "--yes",
            "--state-dir",
            &state,
        ],
    );
    let v = assert_ended(&o, &lab.status(), "run_not_found", Some("no_quarantine"));
    assert_eq!(run_id_in(&v), Some(unknown.as_str()), "run_id: {v}");
    assert!(
        !target.exists(),
        "없는 회차의 restore 가 되돌렸다\n{}",
        o.text
    );

    // 그 회차의 격리물이 깨졌어도 회차의 기록을 쓸 수 없는 것이다(`container_corrupt`). 같은 파일을 `--container` 로
    // 주면 준 파일의 입력 오류(`bad_input`)다.
    let rq = lab
        .path("state")
        .join("quarantine")
        .join(format!("{run_id}.rq"));
    assert!(
        rq.is_file(),
        "치료한 회차의 격리물이 없다: {}",
        rq.display()
    );
    std::fs::write(&rq, b"not a quarantine container\n").expect("격리물 깨기");
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &st,
            "restore",
            "--run",
            &run_id,
            "--yes",
            "--state-dir",
            &state,
        ],
    );
    let v = assert_ended(
        &o,
        &lab.status(),
        "run_not_found",
        Some("container_corrupt"),
    );
    assert_eq!(run_id_in(&v), Some(run_id.as_str()), "run_id: {v}");
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &st,
            "restore",
            "--container",
            &rq.to_string_lossy(),
            "--yes",
            "--state-dir",
            &state,
        ],
    );
    assert_ended(&o, &lab.status(), "bad_input", Some("container_corrupt"));
    assert!(!target.exists(), "깨진 격리물로 되돌렸다\n{}", o.text);

    // 이을 회차의 저장된 계획이 JSON 으로는 읽히지만 봉투 모양이 틀려도(계획 봉투가 아님) 그 회차의 기록을 쓸 수 없는
    // 것이다 — `resume --run` 은 `run_not_found`(갈래 `plan_envelope`)다. 백업을 마치고 파괴를 적기 전에 멈춘 회차로 만든다.
    lab.stop_before_destroying(&run_id);
    let saved = lab
        .path("state")
        .join("plan")
        .join(format!("{run_id}.json"));
    let mut plan = json(&saved);
    assert_eq!(plan["kind"], "remedy.plan", "저장된 계획의 kind: {plan}");
    plan["kind"] = serde_json::Value::from("remedy.scan");
    std::fs::write(&saved, plan.to_string()).expect("저장된 계획 고치기");
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &st,
            "resume",
            "--run",
            &run_id,
            "--yes",
            "--plugin",
            &rule,
            "--state-dir",
            &state,
        ],
    );
    let v = assert_ended(&o, &lab.status(), "run_not_found", Some("plan_envelope"));
    assert_eq!(run_id_in(&v), Some(run_id.as_str()), "run_id: {v}");
}

#[test]
fn reason_output_unwritable() {
    // 4 — 결과 · 이벤트 파일을 쓸 자리에 쓰지 못했다. 갈래가 그 자리다: 결과 폴더(`out_dir` — 회차를 열기 전이라 회차가
    // 없다) · 이벤트 파일(`events_file` — 검사 뒤라 회차가 있고, 수행 전에 멈춰 대상을 바꾸지 않았다). 자리는 폴더 대신
    // 파일이 놓인 경로 아래다.
    let lab = Lab::new("reason_output_unwritable");
    let target = lab.infected_tree();
    let (rule, st, state) = (lab.rule(), lab.st(), lab.state());
    let file = lab.path("a-file");
    std::fs::write(&file, b"not a folder\n").expect("파일");
    let under = |name: &str| file.join(name).to_string_lossy().to_string();
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &st,
            "scan",
            "--plugin",
            &rule,
            "--out-dir",
            &under("out"),
            "--state-dir",
            &state,
        ],
    );
    let v = assert_ended(&o, &lab.status(), "output_unwritable", Some("out_dir"));
    assert_eq!(run_id_in(&v), None, "회차를 열기 전인데 회차를 실었다: {v}");

    let o = remedy(
        "ko",
        &[
            "--status-file",
            &st,
            "run",
            "--plugin",
            &rule,
            "--yes",
            "--events",
            &under("events.ndjson"),
            "--state-dir",
            &state,
        ],
    );
    let v = assert_ended(&o, &lab.status(), "output_unwritable", Some("events_file"));
    assert!(run_id_in(&v).is_some(), "검사 회차가 없다: {v}");
    assert!(
        lab.intact(&target),
        "이벤트 파일을 못 연 치료가 대상을 바꿨다\n{}",
        o.text
    );
}

#[test]
fn reason_state_dir_error() {
    // 4 — 상태 폴더에 쓰지 못했고 이 호출은 이 기계를 바꾸지 않았다(백업 전 — `treatment_interrupted` 가 아니다). 상태
    // 폴더의 저널 자리에 폴더 대신 파일을 둔다.
    let lab = Lab::new("reason_state_dir_error");
    let target = lab.infected_tree();
    let rule = lab.rule();
    std::fs::create_dir_all(lab.path("state")).expect("상태 폴더");
    std::fs::write(lab.path("state").join("journal"), b"not a folder\n").expect("저널 자리");
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "run",
            "--plugin",
            &rule,
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    let v = assert_ended(&o, &lab.status(), "state_dir_error", Some("journal_write"));
    assert!(run_id_in(&v).is_some(), "검사 회차가 없다: {v}");
    assert!(lab.intact(&target), "대상을 바꿨다\n{}", o.text);
    assert!(lab.no_quarantine(), "격리물을 만들었다\n{}", o.text);
}

#[test]
fn status_file_replaces_a_stale_file() {
    // 지난 상태 파일은 이번 호출의 끝이 아니다 — 인자 해석에서 멈춘 4 · `--version` 의 0 뒤에도 그 경로에는 이번 끝만 있다.
    let lab = Lab::new("status_file_replaces_a_stale_file");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let stale =
        b"{\"code\":0,\"name\":\"no_threat\",\"reason\":\"done\",\"run_id\":\"run-stale\"}\n";
    std::fs::write(lab.status(), stale).expect("지난 상태 파일");
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "run",
            "--plugin",
            &rule,
            "--yes",
            "--state-dir",
            &lab.state(),
            "--nope",
        ],
    );
    let v = assert_ended(&o, &lab.status(), "bad_arguments", Some("unknown_option"));
    assert_eq!(run_id_in(&v), None, "지난 파일의 회차가 남았다: {v}");
    assert!(lab.intact(&target), "모르는 옵션의 치료가 대상을 바꿨다");

    std::fs::write(lab.status(), stale).expect("지난 상태 파일");
    let o = remedy("ko", &["--status-file", &lab.st(), "--version"]);
    let v = assert_ended(&o, &lab.status(), "done", Some("version"));
    assert_eq!(run_id_in(&v), None, "지난 파일의 회차가 남았다: {v}");
}

#[test]
fn status_file_unwritten_at_the_end_keeps_the_exit_code_and_leaves_no_stale_file() {
    // 끝에서 상태 파일을 쓰지 못해도 종료 코드는 그대로다. 그 경로의 지난 파일은 시작에 지웠으므로 남지 않는다 — 끝에
    // 쓰지 못한 호출을 지난 끝으로 읽지 않게. 끝에 쓰지 못하는 자리는 상태 파일 경로에 이 실행이 폴더를 만드는 꼴이다:
    // 결과 폴더(`--out-dir`)를 그 아래에 주어 검사가 그 경로를 폴더로 만든다. 상태 폴더 안은 받지 않으므로(4) 그 밖이다.
    let lab =
        Lab::new("status_file_unwritten_at_the_end_keeps_the_exit_code_and_leaves_no_stale_file");
    lab.clean_tree();
    let rule = lab.rule();
    let place = lab.path("o");
    std::fs::write(
        &place,
        b"{\"code\":2,\"name\":\"found_not_remediated\",\"reason\":\"found\"}\n",
    )
    .expect("지난 상태 파일");
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &place.to_string_lossy(),
            "scan",
            "--plugin",
            &rule,
            "--out-dir",
            &place.join("deep").to_string_lossy(),
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(
        o.code, 0,
        "상태 파일을 쓰지 못한 끝이 종료 코드를 바꿨다\n{}",
        o.text
    );
    assert!(
        place.is_dir(),
        "검사가 그 경로를 폴더로 만들지 않아 이 시험이 끝의 쓰기 실패를 재지 못한다\n{}",
        o.text
    );
    let left: Vec<String> = std::fs::read_dir(&lab.dir)
        .expect("시험 폴더")
        .map(|e| e.expect("항목").file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".remedy-status-"))
        .collect();
    assert!(left.is_empty(), "임시 파일이 남았다: {left:?}");
}

#[test]
fn status_file_in_an_unwritable_place_is_four_and_does_nothing() {
    // 상태 파일을 쓸 수 없는 자리면 시작에서 4 로 멈추고 상태 파일은 없다 — 권한 문보다 앞이라(관리자가 아니어도 5 가
    // 아니라 4) 아무것도 하지 않는다. 자리는 없는 폴더 안 · 보통 파일이 아닌 지난 것(폴더 — 지우지 않는다) · 파일
    // 이름으로 끝나지 않는 경로(끝 구분자)다.
    let lab = Lab::new("status_file_in_an_unwritable_place_is_four_and_does_nothing");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let missing = lab.path("no-such-folder").join("status.json");
    let o = remedy_as(
        "no",
        "ko",
        &[
            "--status-file",
            &missing.to_string_lossy(),
            "run",
            "--plugin",
            &rule,
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 4, "{}", o.text);
    assert!(!lab.path("no-such-folder").exists(), "없는 폴더를 만들었다");
    assert!(lab.intact(&target), "대상을 바꿨다\n{}", o.text);
    assert!(!lab.path("state").exists(), "상태 폴더에 썼다\n{}", o.text);

    std::fs::create_dir(lab.status()).expect("상태 파일 자리의 폴더");
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "run",
            "--plugin",
            &rule,
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 4, "{}", o.text);
    assert!(lab.status().is_dir(), "지난 폴더가 바뀌었다");
    assert!(lab.intact(&target), "대상을 바꿨다\n{}", o.text);
    assert!(!lab.path("state").exists(), "상태 폴더에 썼다\n{}", o.text);

    let trailing = format!("{}/", lab.s("trailing.json"));
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &trailing,
            "run",
            "--plugin",
            &rule,
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 4, "{trailing}: {}", o.text);
    assert!(
        !lab.path("trailing.json").exists(),
        "구분자 앞 이름으로 무언가를 만들었다"
    );
    assert!(lab.intact(&target), "대상을 바꿨다\n{}", o.text);
    assert!(!lab.path("state").exists(), "상태 폴더에 썼다\n{}", o.text);
    let left: Vec<String> = std::fs::read_dir(&lab.dir)
        .expect("작업 폴더")
        .map(|e| e.expect("항목").file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".remedy-status-"))
        .collect();
    assert!(left.is_empty(), "임시 파일이 남았다: {left:?}");
}

#[test]
fn status_file_same_as_another_value_is_four_and_touches_nothing() {
    // 상태 파일이 명령줄의 다른 값과 같은 파일이면 4 이고 그 파일을 지우거나 쓰지 않는다 — 받으면 시작에 그 파일을 지우고
    // 끝에 덮어쓴다. `--events` 와 같은 글 · 다른 글로 같은 파일(`<폴더>/../`) · `apply --plan` 의 계획 파일.
    let lab = Lab::new("status_file_same_as_another_value_is_four_and_touches_nothing");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let events = lab.path("events.ndjson");
    let kept: &[u8] = b"keep\n";
    std::fs::write(&events, kept).expect("이벤트 파일");
    std::fs::create_dir_all(lab.path("sub")).expect("하위 폴더");
    let sep = std::path::MAIN_SEPARATOR;
    let ev = events.to_string_lossy().to_string();
    let around = format!("{}{sep}..{sep}events.ndjson", lab.s("sub"));
    for status in [&ev, &around] {
        let o = remedy(
            "ko",
            &[
                "--status-file",
                status,
                "run",
                "--plugin",
                &rule,
                "--yes",
                "--events",
                &ev,
                "--state-dir",
                &lab.state(),
            ],
        );
        assert_eq!(o.code, 4, "{status}: {}", o.text);
        assert_eq!(
            std::fs::read(&events).ok().as_deref(),
            Some(kept),
            "{status}: 이벤트 파일을 건드렸다\n{}",
            o.text
        );
        assert!(lab.intact(&target), "{status}: 대상을 바꿨다\n{}", o.text);
        assert!(
            !lab.path("state").exists(),
            "{status}: 상태 폴더에 썼다\n{}",
            o.text
        );
    }

    let plan = lab.path("plan.json");
    std::fs::write(&plan, kept).expect("계획 파일");
    let p = plan.to_string_lossy().to_string();
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &p,
            "apply",
            "--plan",
            &p,
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 4, "apply: {}", o.text);
    assert_eq!(
        std::fs::read(&plan).ok().as_deref(),
        Some(kept),
        "계획 파일을 건드렸다\n{}",
        o.text
    );
}

#[test]
fn status_file_inside_the_state_folder_is_four_and_touches_nothing() {
    // 상태 파일은 시작에 지우고 끝에 덮어쓴다 — 상태 폴더의 격리물이면 치료 전 원본의 하나뿐인 사본이, machine.key 면 그
    // 폴더의 모든 격리물을 여는 키가 사라진다. --container 의 격리물이 놓인 다른 상태 폴더도 같다.
    let lab = Lab::new("status_file_inside_the_state_folder_is_four_and_touches_nothing");
    let (run_id, treated) = lab.treat_two();
    let state = lab.path("state");
    let container = state.join("quarantine").join(format!("{run_id}.rq"));
    let journal = state.join("journal").join(format!("{run_id}.jsonl"));
    let key = state.join("machine.key");
    let fresh = state.join("status.json");
    for place in [&container, &key, &journal, &fresh] {
        let before = std::fs::read(place).ok();
        let o = remedy(
            "ko",
            &[
                "--status-file",
                &place.to_string_lossy(),
                "restore",
                "--run",
                &run_id,
                "--yes",
                "--state-dir",
                &lab.state(),
            ],
        );
        assert_eq!(o.code, 4, "--status-file {}: {}", place.display(), o.text);
        assert_eq!(
            std::fs::read(place).ok(),
            before,
            "--status-file {} 를 건드렸다\n{}",
            place.display(),
            o.text
        );
    }
    for t in &treated {
        assert!(!t.path.exists(), "4 로 멈출 restore 가 되돌렸다");
    }

    let (handed, pass) = lab.seal_handed(&[(&lab.s("put/x.bin"), b"x")]);
    let elsewhere = lab.path("elsewhere");
    std::fs::create_dir_all(elsewhere.join("quarantine")).expect("다른 상태 폴더");
    std::fs::create_dir_all(elsewhere.join("journal")).expect("다른 상태 폴더의 저널 폴더");
    let moved = elsewhere.join("quarantine").join("handed.rq");
    std::fs::copy(&handed, &moved).expect("격리물 옮기기");
    let beside = elsewhere.join("status.json");
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &beside.to_string_lossy(),
            "restore",
            "--container",
            &moved.to_string_lossy(),
            "--passphrase-file",
            &pass,
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 4, "{}", o.text);
    assert!(!beside.exists(), "상태 파일을 만들었다\n{}", o.text);
    assert!(
        !lab.path("put").join("x.bin").exists(),
        "4 로 멈출 restore 가 되돌렸다"
    );
}

#[test]
fn status_file_inside_the_out_dir_is_four_and_touches_nothing() {
    // 상태 파일이 `--out-dir` 폴더 바로 안이면 4 이고 아무것도 하지 않는다 — 받으면 끝의 이름 바꾸기가 그 폴더의
    // `result.json` 을 덮는다. 있는 결과 폴더의 `result.json` 은 그대로이고, 겹치지 않는 이름이어도 결과 폴더에 아무것도
    // 쓰지 않는다(아직 없는 결과 폴더는 시작 확인이 먼저 막아 단위 시험이 잰다).
    let lab = Lab::new("status_file_inside_the_out_dir_is_four_and_touches_nothing");
    let target = lab.infected_tree();
    let rule = lab.rule();
    std::fs::create_dir_all(lab.path("out")).expect("결과 폴더");
    let result = lab.path("out").join("result.json");
    let kept: &[u8] = b"keep\n";
    std::fs::write(&result, kept).expect("지난 결과 파일");
    let r = result.to_string_lossy().to_string();
    let o = remedy(
        "ko",
        &[
            "run",
            "--plugin",
            &rule,
            "--yes",
            "--out-dir",
            &lab.s("out"),
            "--state-dir",
            &lab.state(),
            "--status-file",
            &r,
        ],
    );
    assert_eq!(o.code, 4, "{}", o.text);
    assert_eq!(
        std::fs::read(&result).ok().as_deref(),
        Some(kept),
        "결과 파일을 건드렸다\n{}",
        o.text
    );
    assert!(lab.intact(&target), "대상을 바꿨다\n{}", o.text);
    assert!(!lab.path("state").exists(), "상태 폴더에 썼다\n{}", o.text);

    // 결과 파일과 이름이 겹치지 않는 새 이름이어도 결과 폴더 바로 안이면 받지 않는다 — 받으면 검사가 돌아(2) 그 폴더에
    // 결과 파일을 쓴다.
    let empty = lab.path("empty-out");
    std::fs::create_dir_all(&empty).expect("빈 결과 폴더");
    let st = empty.join("status.json").to_string_lossy().to_string();
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &st,
            "scan",
            "--plugin",
            &rule,
            "--out-dir",
            &lab.s("empty-out"),
            "--state-dir",
            &lab.state(),
        ],
    );
    assert_eq!(o.code, 4, "scan: {}", o.text);
    let left: Vec<_> = std::fs::read_dir(&empty)
        .expect("결과 폴더")
        .map(|e| e.expect("항목").file_name())
        .collect();
    assert!(
        left.is_empty(),
        "scan: 결과 폴더에 썼다: {left:?}\n{}",
        o.text
    );
    assert!(
        !lab.path("state").exists(),
        "scan: 상태 폴더에 썼다\n{}",
        o.text
    );
}

#[test]
fn status_file_carries_only_the_documented_fields() {
    // 칸은 code · name · reason · detail? · run_id? 다섯뿐이고, 없는 칸은 null 로도 쓰지 않는다 — 갈래만 있는 끝
    // (`--version` · 모르는 옵션) · 회차만 있는 끝(`run --dry-run`).
    let lab = Lab::new("status_file_carries_only_the_documented_fields");
    lab.infected_tree();
    let (rule, st, state) = (lab.rule(), lab.st(), lab.state());
    let keys = |args: &[&str]| -> Vec<String> {
        let o = remedy("ko", args);
        let v = status_of(&lab.status());
        assert_eq!(
            i64::from(o.code),
            v["code"].as_i64().unwrap_or(-1),
            "{args:?}: {}",
            o.text
        );
        std::fs::remove_file(lab.status()).expect("읽은 상태 파일 지우기");
        let mut k: Vec<String> = v.as_object().expect("객체").keys().cloned().collect();
        k.sort();
        k
    };
    assert_eq!(
        keys(&["--status-file", &st, "--version"]),
        ["code", "detail", "name", "reason"]
    );
    assert_eq!(
        keys(&[
            "--status-file",
            &st,
            "scan",
            "--plugin",
            &rule,
            "--state-dir",
            &state,
            "--nope"
        ]),
        ["code", "detail", "name", "reason"]
    );
    assert_eq!(
        keys(&[
            "--status-file",
            &st,
            "run",
            "--plugin",
            &rule,
            "--dry-run",
            "--state-dir",
            &state
        ]),
        ["code", "name", "reason", "run_id"]
    );
}

#[test]
fn status_file_is_written_after_the_result_files() {
    // 상태 파일은 프로세스 끝에 마지막으로 쓴다 — 결과 파일 · 이벤트 파일보다 뒤다(수정 시각이 그보다 이르지 않다).
    let lab = Lab::new("status_file_is_written_after_the_result_files");
    lab.infected_tree();
    let (rule, events) = (lab.rule(), lab.s("events.ndjson"));
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "run",
            "--plugin",
            &rule,
            "--yes",
            "--out-dir",
            &lab.s("out"),
            "--events",
            &events,
            "--state-dir",
            &lab.state(),
        ],
    );
    let at = |p: &Path| {
        std::fs::metadata(p)
            .and_then(|m| m.modified())
            .unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    };
    let status_at = at(&lab.status());
    assert_ended(&o, &lab.status(), "treated", None);
    for p in [
        lab.path("out").join("result.json"),
        lab.path("out").join("plan.json"),
        PathBuf::from(&events),
    ] {
        let file_at = at(&p);
        assert!(
            status_at >= file_at,
            "상태 파일({status_at:?})이 {}({file_at:?})보다 먼저 쓰였다",
            p.display()
        );
    }
}

#[test]
fn status_file_on_a_panic_is_seven_crashed() {
    // 패닉도 상태 파일에 남는다 — 7 · `crashed` · 갈래 `panic`. 검사는 회차 로그를 열기 전에 회차를 적으므로(로그를 열
    // 때 터진다 — 개발 빌드 전용 `REMEDY_PANIC_TEST`) 그 회차를 싣는다.
    let lab = Lab::new("status_file_on_a_panic_is_seven_crashed");
    lab.clean_tree();
    let rule = lab.rule();
    let o = remedy_env(
        &[("REMEDY_ELEVATION", "yes"), ("REMEDY_PANIC_TEST", "1")],
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "scan",
            "--plugin",
            &rule,
            "--out-dir",
            &lab.s("out"),
            "--state-dir",
            &lab.state(),
        ],
    );
    let v = assert_ended(&o, &lab.status(), "crashed", Some("panic"));
    assert!(run_id_in(&v).is_some(), "검사 회차가 없다: {v}");
}

/// UTF-8 이 아닌 낱말 — Windows 는 짝 없는 서로게이트가 든 글이다.
#[cfg(windows)]
fn not_utf8_word() -> OsString {
    use std::os::windows::ffi::OsStringExt;
    OsString::from_wide(&[0x61, 0xD800])
}

/// UTF-8 이 아닌 낱말 — 유닉스는 UTF-8 로 읽히지 않는 바이트가 든 글이다.
#[cfg(unix)]
fn not_utf8_word() -> OsString {
    use std::os::unix::ffi::OsStringExt;
    OsString::from_vec(vec![0x61, 0xFF])
}

#[test]
fn status_file_on_a_non_utf8_argument_is_four() {
    // 인자를 UTF-8 로 읽기 전에 상태 파일을 떼므로, UTF-8 이 아닌 인자의 4 도 남는다(`bad_arguments` · `not_utf8`).
    let lab = Lab::new("status_file_on_a_non_utf8_argument_is_four");
    let target = lab.infected_tree();
    let args: Vec<OsString> = vec![
        "--status-file".into(),
        lab.status().into_os_string(),
        "run".into(),
        "--plugin".into(),
        not_utf8_word(),
        "--yes".into(),
        "--state-dir".into(),
        lab.state().into(),
    ];
    let o = remedy_os(&[("REMEDY_ELEVATION", "yes")], "ko", &args);
    let v = assert_ended(&o, &lab.status(), "bad_arguments", Some("not_utf8"));
    assert_eq!(run_id_in(&v), None, "해석 전인데 회차를 실었다: {v}");
    assert!(lab.intact(&target), "대상을 바꿨다\n{}", o.text);
    assert!(!lab.path("state").exists(), "상태 폴더에 썼다\n{}", o.text);
}

// ─────────────────────────────────────── 막은 끝(5) · 다 보지 못한 끝(6)의 원인
//
// 5 는 원인마다 받는 쪽이 할 일이 다르다 — 다시 부른다(잠금) · 다시 하지 않는다(이미 수행) · 룰 · 목록 · 명령줄을 고친다 ·
// 사람이 본다. 원인마다 그 자리를 개발 빌드로 일으키고, 아무것도 바꾸지 않았는지 함께 본다. 룰 폴더 · 폐기 목록의 서명은
// 시험이 만든 키쌍으로 하고 그 공개키를 `--public-key` 로 준다 — 앵커 없는 개발 빌드는 그 키로 확인한다(`tests/guards.rs`
// · `tests/net_launch.rs` 와 같은 꼴).

/// 이 시험 룰(`contract-test` 1.0.0)의 id · 판.
const RULE_ID: &str = "contract-test";
const RULE_VERSION: &str = "1.0.0";

/// 시험 키쌍 하나와 그 공개키 파일(`file`)의 경로.
fn keypair_at(lab: &Lab, file: &str) -> (minisign::KeyPair, String) {
    let kp = minisign::KeyPair::generate_unencrypted_keypair().expect("키쌍");
    let p = lab.path(file);
    std::fs::write(&p, kp.pk.to_box().expect("공개키 상자").to_string()).expect("공개키");
    (kp, p.to_string_lossy().to_string())
}

/// 폴더를 통째로 서명한다 — 룰 폴더를 서명하는 꼴(`cargo xtask sign`)과 같다. `id` · `version` 은 서명 주석의 신원이다.
fn sign_folder(dir: &Path, kp: &minisign::KeyPair, id: &str, version: &str) {
    let tree = remedy_trust::collect(dir).expect("트리");
    let manifest = remedy_trust::Manifest::render(&tree);
    let comment = remedy_trust::TrustedComment::render(id, version, "2026-12-15T00:00:00Z");
    let sig = minisign::sign(
        Some(&kp.pk),
        &kp.sk,
        manifest.as_bytes(),
        Some(&comment),
        Some("remedy plugin signature"),
    )
    .expect("서명");
    std::fs::write(dir.join(remedy_trust::MANIFEST_NAME), manifest).expect("매니페스트");
    std::fs::write(dir.join(remedy_trust::SIGNATURE_NAME), sig.to_string()).expect("서명 파일");
}

/// 이 시험 룰의 판을 겨누는 폐기 목록을 `kp` 로 서명해 이 시험의 상태 폴더에 둔다(반입한 꼴).
fn revoke_test_rule(lab: &Lab, kp: &minisign::KeyPair) {
    let entries = [remedy_trust::revocation::Entry {
        plugin: RULE_ID.into(),
        below: None,
        exact: Some(RULE_VERSION.into()),
        reason: "contract test".into(),
    }];
    let body = remedy_trust::revocation::render_body(&entries).expect("본문");
    let comment = remedy_trust::revocation::render_comment(1, "2026-12-15T00:00:00Z");
    let sig = minisign::sign(
        Some(&kp.pk),
        &kp.sk,
        body.as_bytes(),
        Some(&comment),
        Some("remedy revocation list"),
    )
    .expect("서명");
    let mut text = sig.to_string();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text.push('\n');
    text.push_str(&body);
    let state = lab.path("state");
    std::fs::create_dir_all(&state).expect("상태 폴더");
    std::fs::write(state.join(remedy_trust::revocation::LIST_FILE), text).expect("폐기 목록");
}

/// 상태 파일의 회차가 있고 이 시험 상태 폴더에 그 회차 로그(`logs/<run_id>.log`)가 있다 — 거절 까닭을 그 로그에서 찾는다.
fn assert_logged(lab: &Lab, v: &serde_json::Value) {
    let run = run_id_in(v).unwrap_or_else(|| panic!("회차가 없다: {v}"));
    let log = lab.path("state").join("logs").join(format!("{run}.log"));
    assert!(log.is_file(), "회차 로그가 없다: {}", log.display());
}

#[test]
fn reason_privilege_required() {
    // 5 — 관리자가 아니다(`not_admin` — 관리자로 다시 부른다). 인자 · 룰은 옳은 치료다. 권한 문은 검사 전이라 회차가
    // 없고 아무것도 바꾸지 않는다. 권한을 재지 못한 갈래(`unknown`)는 개발 빌드의 되돌림(`REMEDY_ELEVATION` 은 예 ·
    // 아니오만 준다)으로 닿지 않는다.
    let lab = Lab::new("reason_privilege_required");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let o = remedy_as(
        "no",
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "run",
            "--plugin",
            &rule,
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    let v = assert_ended(&o, &lab.status(), "privilege_required", Some("not_admin"));
    assert_eq!(run_id_in(&v), None, "검사 전인데 회차를 실었다: {v}");
    assert!(lab.intact(&target), "대상을 바꿨다\n{}", o.text);
    assert!(lab.no_quarantine(), "격리물을 만들었다\n{}", o.text);
}

#[test]
fn reason_rule_signature_refused() {
    // 5 — 룰 폴더의 서명이 없거나 서명한 것과 다르다(룰을 다시 받는다). `plugin verify` 가 준 공개키로 확인한다 — 박힌
    // 앵커로 확인하는 `scan` · `run` 의 갈래는 앵커 없는 개발 빌드로 닿지 않는다(같은 사슬 `SignedDir` 이다). 갈래가 그
    // 까닭이다: 서명 없음(`not_signed`) · 서명한 뒤 바뀜(`tampered`). 대조 — 서명한 그대로면 0 이다.
    let lab = Lab::new("reason_rule_signature_refused");
    let folder = lab.path("signed");
    std::fs::create_dir_all(&folder).expect("룰 폴더");
    let manifest = folder.join("plugin.yaml");
    std::fs::copy(lab.rule(), &manifest).expect("룰");
    let (kp, key) = keypair_at(&lab, "pub.key");
    let (st, state) = (lab.st(), lab.state());
    let dir = folder.to_string_lossy().to_string();
    let verify = || {
        remedy(
            "ko",
            &[
                "--status-file",
                &st,
                "plugin",
                "verify",
                "--dir",
                &dir,
                "--public-key",
                &key,
                "--state-dir",
                &state,
            ],
        )
    };
    let v = assert_ended(
        &verify(),
        &lab.status(),
        "rule_signature_refused",
        Some("not_signed"),
    );
    assert_eq!(run_id_in(&v), None, "plugin verify 가 회차를 실었다: {v}");

    sign_folder(&folder, &kp, RULE_ID, RULE_VERSION);
    assert_ended(&verify(), &lab.status(), "done", None);

    let mut text = std::fs::read_to_string(&manifest).expect("룰");
    text.push_str("# changed after signing\n");
    std::fs::write(&manifest, text).expect("룰");
    assert_ended(
        &verify(),
        &lab.status(),
        "rule_signature_refused",
        Some("tampered"),
    );
}

#[test]
fn reason_rule_revoked() {
    // 5 — 반입한 폐기 목록이 이 룰의 판을 겨눈다(`revoked` — 새 룰을 받는다). 검사 · 계획 · 승인보다 앞에서 멈춰 `--yes`
    // 로도 바꾸지 않는다. 회차는 있다 — 회차 로그를 연 뒤의 거절이라 그 로그(`support-bundle --run`)에 까닭이 남는다.
    let lab = Lab::new("reason_rule_revoked");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let (kp, key) = keypair_at(&lab, "pub.key");
    revoke_test_rule(&lab, &kp);
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "run",
            "--plugin",
            &rule,
            "--yes",
            "--public-key",
            &key,
            "--state-dir",
            &lab.state(),
        ],
    );
    let v = assert_ended(&o, &lab.status(), "rule_revoked", Some("revoked"));
    assert_logged(&lab, &v);
    assert!(lab.intact(&target), "폐기된 룰이 대상을 바꿨다\n{}", o.text);
    assert!(lab.no_quarantine(), "격리물을 만들었다\n{}", o.text);
}

#[test]
fn reason_trust_list_refused() {
    // 5 — 상태 폴더의 폐기 목록을 믿을 수 없다(`revocation_signature` — 준 공개키와 다른 키로 서명했다 · 목록을 다시
    // 반입한다). 바꿔치기된 목록을 조용히 넘기지 않는다 — 그 목록이 이 룰을 겨누는지와 상관없이 멈춘다. 회차는 폐기
    // 거절과 같이 있다.
    let lab = Lab::new("reason_trust_list_refused");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let (other, _) = keypair_at(&lab, "other.key");
    let (_, key) = keypair_at(&lab, "pub.key");
    revoke_test_rule(&lab, &other);
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "run",
            "--plugin",
            &rule,
            "--yes",
            "--public-key",
            &key,
            "--state-dir",
            &lab.state(),
        ],
    );
    let v = assert_ended(
        &o,
        &lab.status(),
        "trust_list_refused",
        Some("revocation_signature"),
    );
    assert_logged(&lab, &v);
    assert!(lab.intact(&target), "대상을 바꿨다\n{}", o.text);
    assert!(lab.no_quarantine(), "격리물을 만들었다\n{}", o.text);
}

#[test]
fn reason_plan_guard() {
    // 5 — 계획 단계의 가드가 계획을 거부했다(룰 · `--config` 를 검토한다). 지울 파일 수 상한을 0 으로 낮춘 `--config` 로
    // 파일 하나의 격리가 폭주 차단에 걸리게 한다 — 갈래는 걸린 가드(`g5`)이고 회차는 그 검사의 것이다.
    let lab = Lab::new("reason_plan_guard");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let config = lab.s("limits.yaml");
    std::fs::write(
        &config,
        "limits:\n  total_files: 0\n  recursive_children: 0\n",
    )
    .expect("설정");
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "run",
            "--plugin",
            &rule,
            "--yes",
            "--config",
            &config,
            "--state-dir",
            &lab.state(),
        ],
    );
    let v = assert_ended(&o, &lab.status(), "plan_guard", Some("g5"));
    assert!(run_id_in(&v).is_some(), "검사 회차가 없다: {v}");
    assert!(
        lab.intact(&target),
        "가드가 막은 계획이 대상을 바꿨다\n{}",
        o.text
    );
    assert!(lab.no_quarantine(), "격리물을 만들었다\n{}", o.text);
}

#[test]
fn reason_recheck_refused() {
    // 5 — 실행 직전 다시 검사가 계획을 받지 않았다. 대상만 읽기 상한 밖으로 고친 계획이다. 갈래가 할 일을 가른다: 계획에
    // 실린 상한으로 잰 위반은 걸린 가드(`g6` — 이 기계에서 다시 검사해 새 계획을 짓는다), 상한 칸이 없고 `--plugin` 도
    // 없어 상한을 세우지 못했으면 `read_ceiling`(그 계획을 지은 룰을 준다). 회차는 계획의 것이다.
    let lab = Lab::new("reason_recheck_refused");
    let payload = lab.infected_tree();
    let victim = lab.outside_victim();
    let rule = lab.rule();
    let plan = lab.scanned_plan(&rule);
    let plan_run = run_id_of(&plan);
    for (ceiling, file, detail) in [
        (true, "tampered.json", "g6"),
        (false, "bare.json", "read_ceiling"),
    ] {
        let p = lab.retarget(&plan, &victim, ceiling, file);
        let o = remedy(
            "ko",
            &[
                "--status-file",
                &lab.st(),
                "apply",
                "--plan",
                &p,
                "--yes",
                "--state-dir",
                &lab.state(),
            ],
        );
        let v = assert_ended(&o, &lab.status(), "recheck_refused", Some(detail));
        assert_eq!(run_id_in(&v), Some(plan_run.as_str()), "{detail}: {v}");
        assert!(
            lab.intact(&victim),
            "{detail}: 상한 밖 파일을 바꿨다\n{}",
            o.text
        );
        assert!(lab.intact(&payload), "{detail}: 대상을 바꿨다\n{}", o.text);
        assert!(
            lab.nothing_written(),
            "{detail}: 상태 폴더에 썼다\n{}",
            o.text
        );
    }
}

#[test]
fn reason_unattended_refused() {
    // 5 — `--yes` 로 받은 계획에 신뢰 루트 인증서 제거가 들었다(`root_certificate` — 사람이 있는 자리에서 `--yes` 없이
    // 부른다). 손 계획의 대상은 신뢰 루트 자리의 없는 인증서다([`ABSENT_ROOT_CERTIFICATE`]). 회차는 그 계획의 것이다.
    // 이동식 매체 갈래(`removable_media`)는 계획기가 그 드라이브를 보고 다는 표지라 단위 시험
    // (`unattended_refusals_name_what_needs_a_person`)이 잰다.
    let lab = Lab::new("reason_unattended_refused");
    let plan = serde_json::json!({
        "schema_version": 1, "kind": "remedy.plan", "run_id": "run-cert",
        "created": "2026-12-15T00:00:00Z",
        "host": { "hostname": "h", "os": std::env::consts::OS, "version": "1", "arch": "amd64" },
        "core": { "version": VERSION, "build": "contract" }, "plugins": [],
        "actions": [{
            "seq": 1, "op": "cert_store.remove", "target": ABSENT_ROOT_CERTIFICATE,
            "because": ["cert#0"], "reversible": true, "risk": "high"
        }],
        "verdicts": ["cert"]
    });
    std::fs::write(
        lab.path("plan.json"),
        serde_json::to_vec_pretty(&plan).expect("계획"),
    )
    .expect("계획");
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "apply",
            "--plan",
            &lab.s("plan.json"),
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    let v = assert_ended(
        &o,
        &lab.status(),
        "unattended_refused",
        Some("root_certificate"),
    );
    assert_eq!(run_id_in(&v), Some("run-cert"), "run_id: {v}");
    assert!(lab.nothing_written(), "상태 폴더에 썼다\n{}", o.text);
}

#[test]
fn reason_run_locked() {
    // 5 — 같은 상태 폴더를 다른 remedy 작업이 쥐었다(`busy` — 그 작업이 끝난 뒤 다시 부른다). 이 시험이 그 폴더의 잠금을
    // 쥔 채 치료를 부른다. 검사는 마쳐 회차가 있고, 수행 전에 멈춰 대상을 바꾸지 않는다.
    let lab = Lab::new("reason_run_locked");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let held = remedy_core::RunLock::acquire(&lab.path("state")).expect("잠금");
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "run",
            "--plugin",
            &rule,
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    drop(held);
    let v = assert_ended(&o, &lab.status(), "run_locked", Some("busy"));
    assert!(run_id_in(&v).is_some(), "검사 회차가 없다: {v}");
    assert!(lab.intact(&target), "잠긴 채 대상을 바꿨다\n{}", o.text);
    assert!(lab.no_quarantine(), "격리물을 만들었다\n{}", o.text);
}

#[test]
fn reason_already_applied() {
    // 5 — 이미 끝까지 수행된 계획이다(다시 하지 않는다). 치료를 마친 회차의 계획을 `apply --plan` 으로 다시 주고, 같은
    // 회차를 `resume --run` 으로도 부른다 — 둘 다 그 회차를 싣고 저널 · 격리물을 바꾸지 않는다.
    let lab = Lab::new("reason_already_applied");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let run_id = lab.treat(&rule, &target);
    let (state, st) = (lab.state(), lab.st());
    let journal = lab
        .path("state")
        .join("journal")
        .join(format!("{run_id}.jsonl"));
    let container = lab
        .path("state")
        .join("quarantine")
        .join(format!("{run_id}.rq"));
    let kept = |p: &Path| std::fs::read(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    let (j, c) = (kept(&journal), kept(&container));
    let plan = lab.s("treat-out/plan.json");
    let calls: [Vec<&str>; 2] = [
        vec![
            "--status-file",
            &st,
            "apply",
            "--plan",
            &plan,
            "--yes",
            "--state-dir",
            &state,
        ],
        vec![
            "--status-file",
            &st,
            "resume",
            "--run",
            &run_id,
            "--yes",
            "--plugin",
            &rule,
            "--state-dir",
            &state,
        ],
    ];
    for args in &calls {
        let o = remedy("ko", args);
        let v = assert_ended(&o, &lab.status(), "already_applied", None);
        assert_eq!(run_id_in(&v), Some(run_id.as_str()), "{}: {v}", args[2]);
        assert!(
            kept(&journal) == j && kept(&container) == c,
            "{}: 저널이나 격리물을 바꿨다\n{}",
            args[2],
            o.text
        );
    }
}

#[test]
fn reason_not_resumable() {
    // 5 — 치료 전으로 되돌린 회차라 잇지 않는다(`restored` — 다시 검사해 새로 계획한다). 백업을 마치고 파괴를 적기 전에
    // 멈춘 회차를 `restore` 로 되돌린 뒤 `resume --run` 으로 부른다. 회차는 `--run` 의 것이고 되돌린 대상은 그대로다.
    let lab = Lab::new("reason_not_resumable");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let run_id = lab.treat(&rule, &target);
    lab.stop_before_destroying(&run_id);
    let state = lab.state();
    let o = remedy(
        "ko",
        &["restore", "--run", &run_id, "--yes", "--state-dir", &state],
    );
    assert_eq!(o.code, 0, "restore: {}", o.text);
    assert!(lab.intact(&target), "되돌리지 않았다\n{}", o.text);
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "resume",
            "--run",
            &run_id,
            "--yes",
            "--plugin",
            &rule,
            "--state-dir",
            &state,
        ],
    );
    let v = assert_ended(&o, &lab.status(), "not_resumable", Some("restored"));
    assert_eq!(run_id_in(&v), Some(run_id.as_str()), "run_id: {v}");
    assert!(lab.intact(&target), "되돌린 대상을 다시 바꿨다\n{}", o.text);
}

#[test]
fn reason_backup_failed() {
    // 5 — 백업 단계에서 멈췄고 아무것도 바꾸지 않았다(공간 · 대상을 확인한 뒤 다시 부른다). 검사가 지은 계획의 대상이 그
    // 뒤에 사라져 `apply --plan` 이 수행 직전에 담지 못한 꼴이다. 갈래는 없다. 회차는 계획의 것이고 격리물을 만들지 않는다.
    let lab = Lab::new("reason_backup_failed");
    let target = lab.infected_tree();
    let rule = lab.rule();
    let plan = lab.scanned_plan(&rule);
    let plan_run = run_id_of(&plan);
    std::fs::remove_file(&target).expect("대상 치우기");
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "apply",
            "--plan",
            &plan.to_string_lossy(),
            "--yes",
            "--state-dir",
            &lab.state(),
        ],
    );
    let v = assert_ended(&o, &lab.status(), "backup_failed", None);
    assert_eq!(run_id_in(&v), Some(plan_run.as_str()), "run_id: {v}");
    assert!(lab.no_quarantine(), "격리물을 만들었다\n{}", o.text);
}

#[test]
fn reason_restore_blocked() {
    // 5 — 복원 가드가 막았다(`protected` — 보호 대상이나 이 기계의 기록이 없는 자리에는 쓰지 않는다). 넘겨받은 격리물(이 기계의 저널에 그 회차의 기록이
    // 없다)의 항목이 보호 경로로 되돌아갈 자리를 가리킨다(`tests/restore.rs` 와 같은 꼴 · 열쇠말로 연다). `--yes` 없이
    // 부른다 — 가드는 목록을 보이기 전에 멈추므로 원인은 같고, 무엇이 어긋나도 아무것도 쓰지 않는다. 회차는 그 격리물에
    // 적힌 것이다.
    let lab = Lab::new("reason_restore_blocked");
    let bait = if cfg!(windows) {
        "C:\\Windows\\System32\\remedy-contract-must-not-write.dll"
    } else {
        "/etc/remedy-contract-must-not-write"
    };
    let safe = lab.s("safe.bin");
    let key = remedy_core::quarantine::ContentKey::generate().expect("내용 키");
    let header = remedy_core::quarantine::Header {
        run_id: "run-handed-over".into(),
        created: "2026-12-15T00:00:00Z".into(),
        core_version: VERSION.into(),
        cipher: "xchacha20poly1305".into(),
        wraps: vec![remedy_quarantine::wrap_with_passphrase("contract", &key).expect("열쇠말")],
    };
    let mut b = remedy_quarantine::Builder::new(header, "contract-fixture");
    for (origin, content) in [(safe.as_str(), &b"safe"[..]), (bait, &b"bait"[..])] {
        b.add(remedy_quarantine::Entry {
            kind: remedy_sdk::EntryKind::File,
            origin: origin.to_string(),
            meta: serde_json::json!({}),
            content: content.to_vec(),
        });
    }
    std::fs::write(lab.path("handed.rq"), b.seal(&key).expect("봉인")).expect("격리물");
    std::fs::write(lab.path("pass.txt"), "contract").expect("열쇠말 파일");
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "restore",
            "--container",
            &lab.s("handed.rq"),
            "--passphrase-file",
            &lab.s("pass.txt"),
            "--state-dir",
            &lab.state(),
        ],
    );
    let v = assert_ended(&o, &lab.status(), "restore_blocked", Some("protected"));
    assert_eq!(run_id_in(&v), Some("run-handed-over"), "run_id: {v}");
    assert!(!Path::new(bait).exists(), "보호 경로에 썼다\n{}", o.text);
    assert!(
        !Path::new(&safe).exists(),
        "가드가 막았는데 썼다\n{}",
        o.text
    );
}

#[test]
fn reason_companion_refused() {
    // 5 — 네트워크 점검 룰을 맡을 동반 프로그램 `remedy-net` 폴더가 실행 파일 옆에 없다(`absent` — 받은 꾸러미를 통째로
    // 다시 푼다). 시험 바이너리 옆(cargo 의 빌드 폴더)에는 그 폴더가 없다. 띄우기 전에 멈추므로 결과 폴더가 없고, 회차는
    // 네트워크 점검 룰이라 늘 없다(회차 로그를 열지 않는다 — 문서 §4 의 `run_id`).
    let lab = Lab::new("reason_companion_refused");
    let rule = lab.path("net.yaml");
    std::fs::write(
        &rule,
        "schema_version: 1\nid: contract-net\nversion: 1.0.0\nmin_core: '1.4.0'\n\
         platforms: [windows, linux]\nname: { ko: '원격 점검', en: 'remote check' }\n\
         kind: check\nnetwork: url\nscan_roots: []\nsubjects: []\ndetect: []\n",
    )
    .expect("룰");
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "scan",
            "--plugin",
            &rule.to_string_lossy(),
            "--out-dir",
            &lab.s("out"),
            "--url",
            "http://127.0.0.1:9/",
            "--state-dir",
            &lab.state(),
        ],
    );
    let v = assert_ended(&o, &lab.status(), "companion_refused", Some("absent"));
    assert_eq!(
        run_id_in(&v),
        None,
        "네트워크 점검 룰인데 회차를 실었다: {v}"
    );
    assert!(
        !lab.path("out").exists(),
        "점검하지 않았는데 결과 폴더가 생겼다\n{}",
        o.text
    );
}

#[test]
fn reason_not_all_seen() {
    // 6 — 다 보지 못했다(권한 · 상한 · 룰을 확인한 뒤 다시 부른다). 갈래는 다 보지 못한 첫 까닭의 칸 이름이다 — 여기서는
    // 치료 룰이 선언한 읽을 자리가 전부 없다(`missing_roots`). 회차는 그 검사의 것이다.
    let lab = Lab::new("reason_not_all_seen");
    let rule = lab.rule();
    assert!(!lab.path("tree").exists(), "읽을 자리가 있다");
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "scan",
            "--plugin",
            &rule,
            "--out-dir",
            &lab.s("out"),
            "--state-dir",
            &lab.state(),
        ],
    );
    let v = assert_ended(&o, &lab.status(), "not_all_seen", Some("missing_roots"));
    let scan_run = run_id_of(&lab.path("out").join("scan.json"));
    assert_eq!(run_id_in(&v), Some(scan_run.as_str()), "run_id: {v}");
}

#[test]
fn reason_needs_review() {
    // 6 — 점검 룰의 확인 필요뿐이다(`unconfirmed` — 사람이 본다). 앱(`app.bin`)은 있는데 고친 판인지 가릴 근거가 없다고
    // 룰이 선언했다(`verdict.unconfirmed` — `tests/check_review.rs` 와 같은 꼴). 고치기 전 표식(`old.flag`)이 없어 취약
    // 판정은 서지 않는다. 회차는 그 검사의 것이다.
    let lab = Lab::new("reason_needs_review");
    let root = lab.path("tree");
    std::fs::create_dir_all(&root).expect("트리");
    std::fs::write(root.join("app.bin"), b"APP").expect("앱");
    let rule = lab.path("check.yaml");
    std::fs::write(
        &rule,
        format!(
            "schema_version: 1\nid: contract-check\nversion: 1.0.0\nmin_core: '1.3.0'\n\
             platforms: [windows, linux]\nkind: check\nname: {{ ko: '확인 필요', en: 'review' }}\n\
             scan_roots: ['{root}']\nsubjects: [file]\ndetect:\n  - id: present\n    subject: file\n    \
             where:\n      - {{ field: path, op: ends_with, value: 'app.bin' }}\n  - id: old\n    \
             subject: file\n    where:\n      - {{ field: path, op: ends_with, value: 'old.flag' }}\n\
             verdict:\n  require: 'old'\n  unconfirmed:\n    - when: 'present'\n      \
             why: {{ ko: '고친 판인지 가릴 근거가 없습니다', en: 'no basis to tell whether it is fixed' }}\n",
            root = sq(&root)
        ),
    )
    .expect("룰");
    let o = remedy(
        "ko",
        &[
            "--status-file",
            &lab.st(),
            "scan",
            "--plugin",
            &rule.to_string_lossy(),
            "--out-dir",
            &lab.s("out"),
            "--state-dir",
            &lab.state(),
        ],
    );
    let v = assert_ended(&o, &lab.status(), "needs_review", Some("unconfirmed"));
    let scan_run = run_id_of(&lab.path("out").join("scan.json"));
    assert_eq!(run_id_in(&v), Some(scan_run.as_str()), "run_id: {v}");
}

#[test]
fn reason_companion_failed() {
    // 7 — 동반 프로그램 `remedy-net` 을 띄우지 못했다(`spawn` — 다시 부르고, 되풀이되면 신고한다). 서명 확인은 지나야
    // 닿는 자리라 개발 빌드 전용 시험 공개키 자리(`REMEDY_NET_ANCHOR` — `tests/net_launch.rs` 와 같다)에 이 시험의 키를
    // 주고, 실행 파일 사본 옆 `remedy-net` 폴더에 실행할 수 없는 파일을 그 프로그램 이름으로 두어 서명한다. 네트워크 점검
    // 룰이라 회차가 없다(문서 §4 의 `run_id`). `remedy-net` 이 7 · 약속 밖 번호 · 신호로 끝나는 갈래는 단위 시험
    // (`net.rs` 의 `the_companion_exit_code_carries_a_reason`)이 잰다 — 개발 빌드가 띄우는 본체 사본은 모르는 명령으로
    // 4 를 내 그렇게 끝나지 않는다.
    let lab = Lab::new("reason_companion_failed");
    let exe = lab.path(if cfg!(windows) {
        "remedy.exe"
    } else {
        "remedy"
    });
    std::fs::copy(EXE, &exe).expect("실행 파일 사본");
    let net = lab.path("remedy-net");
    std::fs::create_dir_all(&net).expect("동반 프로그램 폴더");
    let program = if cfg!(windows) {
        "remedy-net.exe"
    } else {
        "remedy-net"
    };
    std::fs::write(net.join(program), b"not a program\n").expect("실행할 수 없는 파일");
    let kp = minisign::KeyPair::generate_unencrypted_keypair().expect("키쌍");
    sign_folder(&net, &kp, "remedy-net", VERSION);
    let boxed = kp.pk.to_box().expect("공개키 상자").to_string();
    let anchor = boxed.lines().nth(1).expect("공개키 줄").trim().to_string();
    let rule = lab.path("net.yaml");
    std::fs::write(
        &rule,
        "schema_version: 1\nid: contract-net\nversion: 1.0.0\nmin_core: '1.4.0'\n\
         platforms: [windows, linux]\nname: { ko: '원격 점검', en: 'remote check' }\n\
         kind: check\nnetwork: url\nscan_roots: []\nsubjects: []\ndetect: []\n",
    )
    .expect("룰");
    let args: Vec<OsString> = vec![
        "--status-file".into(),
        lab.status().into_os_string(),
        "scan".into(),
        "--plugin".into(),
        rule.into_os_string(),
        "--out-dir".into(),
        lab.path("out").into_os_string(),
        "--url".into(),
        "http://127.0.0.1:9/".into(),
        "--state-dir".into(),
        lab.state().into(),
    ];
    let o = remedy_exe(
        &exe,
        &[
            ("REMEDY_ELEVATION", "yes"),
            ("REMEDY_NET_ANCHOR", anchor.as_str()),
        ],
        "ko",
        &args,
    );
    let v = assert_ended(&o, &lab.status(), "companion_failed", Some("spawn"));
    assert_eq!(
        run_id_in(&v),
        None,
        "네트워크 점검 룰인데 회차를 실었다: {v}"
    );
}
