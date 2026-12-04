//! 점검 룰의 *확인 필요* — `verdict.unconfirmed` (2026-11-09 · 코어 1.3.0) — 와 찾은 줄의 문구
//! `detect[].label` (2026-11-13 · 코어 1.13.0).
//!
//! 바이너리를 실제로 띄운다. 평가기 · 관측 · 종료 코드 · 화면이 **한 줄로 이어져야** 뜻이 있다 —
//! 평가기가 사유를 실어도 합치는 자리(`remedy-core`)가 버리면 0 이 나가고, 종료 코드가 6 이어도
//! 화면이 *"다 보지 못해"* 라고 하면 다 본 사람에게 틀린 말을 한다.

use std::path::{Path, PathBuf};
use std::process::Command;

const EXE: &str = env!("CARGO_BIN_EXE_remedy");

const WHY_KO: &str = "앱이 고친 판인지 가릴 근거가 없습니다";

fn work(name: &str) -> PathBuf {
    let d = std::env::temp_dir()
        .join("remedy-cli-check-review")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("작업 디렉터리");
    d
}

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run(args: &[&str]) -> Run {
    // 시험은 한국어 문구를 단정한다. 기본 언어는 영어다 (2026-09-06).
    run_in("ko", args)
}

fn run_in(lang: &str, args: &[&str]) -> Run {
    let out = Command::new(EXE)
        .args(args)
        .env("REMEDY_ELEVATION", "yes")
        .env("REMEDY_LANG", lang)
        .output()
        .unwrap_or_else(|e| panic!("{EXE} 실행 실패: {e}"));
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
    }
}

/// 앱 하나가 깔린 자리. `old` 면 *고치기 전* 표식도 함께 둔다.
fn tree(base: &Path, old: bool) -> PathBuf {
    let root = base.join("tree");
    std::fs::create_dir_all(&root).expect("트리");
    std::fs::write(root.join("app.bin"), b"APP").expect("app");
    if old {
        std::fs::write(root.join("old.flag"), b"OLD").expect("old");
    }
    root
}

/// 점검 룰 — 고치기 전 표식이 있으면 취약, 앱만 있으면 `review` 일 때 확인 필요.
fn plugin(base: &Path, root: &Path, review: bool) -> PathBuf {
    check_plugin(base, root, review, false)
}

/// [`plugin`] 과 같은 룰에 낱말 묶음 `terms: adoption`(코어 1.32.0)을 단 판.
fn adopted_plugin(base: &Path, root: &Path, review: bool) -> PathBuf {
    check_plugin(base, root, review, true)
}

fn check_plugin(base: &Path, root: &Path, review: bool, adoption: bool) -> PathBuf {
    let dir = base.join("plug");
    std::fs::create_dir_all(&dir).expect("플러그인 디렉터리");
    let unconfirmed = if review {
        format!(
            "  unconfirmed:\n    - when: 'present'\n      why: {{ ko: '{WHY_KO}', en: 'no basis to tell whether the app is fixed' }}\n"
        )
    } else {
        String::new()
    };
    let (min_core, terms) = if adoption {
        ("1.32.0", "terms: adoption\n")
    } else {
        ("1.3.0", "")
    };
    let p = dir.join("plugin.yaml");
    std::fs::write(
        &p,
        format!(
            r#"schema_version: 1
id: check-review-test
version: 1.0.0
min_core: '{min_core}'
platforms: [windows, linux]
kind: check
{terms}name: {{ ko: '확인 필요 시험', en: 'review test' }}
scan_roots: ['{root}']
subjects: [file]
detect:
  - id: present
    subject: file
    where:
      - {{ field: path, op: ends_with, value: 'app.bin' }}
  - id: old
    subject: file
    where:
      - {{ field: path, op: ends_with, value: 'old.flag' }}
verdict:
  require: 'old'
{unconfirmed}"#,
            root = root.display()
        ),
    )
    .expect("plugin.yaml");
    p
}

const LABEL_KO: &str = "고치기 전 판 — CVE-0000-0001";
const LABEL_EN: &str = "unfixed build - CVE-0000-0001";

/// 점검 룰 — 고치기 전 표식을 찾는 규칙에 **문구**를 단 모양.
fn labeled_plugin(base: &Path, root: &Path) -> PathBuf {
    let dir = base.join("plug");
    std::fs::create_dir_all(&dir).expect("플러그인 디렉터리");
    let p = dir.join("plugin.yaml");
    std::fs::write(
        &p,
        format!(
            r#"schema_version: 1
id: label-test
version: 1.0.0
min_core: '1.13.0'
platforms: [windows, linux]
kind: check
name: {{ ko: '문구 시험', en: 'label test' }}
scan_roots: ['{root}']
subjects: [file]
detect:
  - id: old
    subject: file
    where:
      - {{ field: path, op: ends_with, value: 'old.flag' }}
    label: {{ ko: '{LABEL_KO}', en: '{LABEL_EN}' }}
verdict:
  require: 'old'
"#,
            root = root.display()
        ),
    )
    .expect("plugin.yaml");
    p
}

fn scan(base: &Path, plugin: &Path) -> (Run, serde_json::Value) {
    let out = base.join("out");
    std::fs::create_dir_all(&out).expect("out");
    let r = run(&[
        "scan",
        "--plugin",
        &plugin.display().to_string(),
        "--out-dir",
        &out.display().to_string(),
    ]);
    let p = out.join("scan.json");
    let s = serde_json::from_slice(&std::fs::read(&p).unwrap_or_else(|e| {
        panic!(
            "{} 를 읽지 못했다: {e}\n{}\n{}",
            p.display(),
            r.stdout,
            r.stderr
        )
    }))
    .expect("json");
    (r, s)
}

#[test]
fn an_app_with_no_fix_evidence_is_review_needed_not_clean() {
    let base = work("review");
    let root = tree(&base, false);
    let (r, s) = scan(&base, &plugin(&base, &root, true));
    assert_eq!(r.code, 6, "{}\n{}", r.stdout, r.stderr);
    // 무엇을 확인할지 — 항목은 표준 출력에 번호와 함께, 까닭은 `주의` 아래 룰의 말로.
    assert!(r.stdout.contains("확인이 필요한 항목:"), "{}", r.stdout);
    assert!(r.stdout.contains("app.bin"), "{}", r.stdout);
    // 사유 줄은 룰의 문장 그대로다 — 그룹 수를 붙이면 항목 수와 어긋난다.
    assert!(r.stderr.contains(&format!("- {WHY_KO}")), "{}", r.stderr);
    assert!(!r.stderr.contains("1곳"), "{}", r.stderr);
    // 다 **보았다** — 결과 줄이 *"다 보지 못해"* 라고 하지 않는다.
    assert!(
        r.stdout.contains("확인이 필요합니다. 위에 적은 항목은"),
        "{}",
        r.stdout
    );
    assert!(!r.stdout.contains("다 보지 못해"), "{}", r.stdout);
    // 산출물이 홀로 읽힌다 — 까닭과 그룹이 `scan.json` 에 있다(봉투는 본문을 펴서 싣는다).
    let notes = &s["observation"]["unconfirmed"];
    assert_eq!(notes[0]["why"]["ko"], WHY_KO, "{s}");
    assert_eq!(notes[0]["groups"][0], "g0", "{s}");
}

#[test]
fn a_vulnerable_app_is_still_vulnerable() {
    // **찾은 것이 모르는 것보다 앞선다** — 고치기 전 표식이 있으면 2 다.
    let base = work("found");
    let root = tree(&base, true);
    let (r, s) = scan(&base, &plugin(&base, &root, true));
    assert_eq!(r.code, 2, "{}\n{}", r.stdout, r.stderr);
    assert!(r.stdout.contains("취약합니다."), "{}", r.stdout);
    assert!(
        s["observation"].is_object() && s["observation"]["unconfirmed"].is_null(),
        "판정이 선 그룹을 확인 필요로 셌다: {s}"
    );
}

#[test]
fn without_the_field_the_same_rule_says_what_it_said_before() {
    // 이 칸이 없으면 전과 같다 — 앱만 있는 자리는 0 이고, 산출물에 키조차 없다(불변식 I1).
    let base = work("plain");
    let root = tree(&base, false);
    let (r, s) = scan(&base, &plugin(&base, &root, false));
    assert_eq!(r.code, 0, "{}\n{}", r.stdout, r.stderr);
    assert!(
        r.stdout.contains("취약한 곳을 찾지 못했습니다."),
        "{}",
        r.stdout
    );
    assert!(!r.stdout.contains("확인이 필요"), "{}", r.stdout);
    assert!(
        s["observation"].is_object() && s["observation"]["unconfirmed"].is_null(),
        "{s}"
    );
}

#[test]
fn a_rule_label_is_written_under_what_it_found_and_kept_in_the_result() {
    // 옛 Log4j 스캐너가 찾은 것마다 CVE 를 적던 칸 — 룰이 적은 문구가 찾은 줄 바로 아래에 서고,
    // 결과의 증거에도 두 언어로 남는다. 코어에는 CVE 가 없다.
    let base = work("label");
    let root = tree(&base, true);
    let (r, s) = scan(&base, &labeled_plugin(&base, &root));
    assert_eq!(r.code, 2, "{}\n{}", r.stdout, r.stderr);
    let lines: Vec<&str> = r.stdout.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.trim_start().starts_with("1. ") && l.ends_with("old.flag"))
        .unwrap_or_else(|| panic!("찾은 줄이 없다:\n{}", r.stdout));
    assert_eq!(
        lines.get(at + 1).copied(),
        Some(format!("      {LABEL_KO}").as_str()),
        "{}",
        r.stdout
    );
    let evidence = s["evidence"].as_array().expect("증거");
    assert!(
        evidence
            .iter()
            .any(|e| e["label"]["en"] == LABEL_EN && e["label"]["ko"] == LABEL_KO),
        "{s}"
    );
}

#[test]
fn run_closes_with_the_review_line_too() {
    // `run` 은 마무리 화면(`render_closing`)이 결과 줄을 짓는다 — 그 길도 같은 말을 해야 한다.
    let base = work("run");
    let root = tree(&base, false);
    let p = plugin(&base, &root, true);
    let out = base.join("out");
    std::fs::create_dir_all(&out).expect("out");
    let state = base.join("state");
    let r = run(&[
        "run",
        "--plugin",
        &p.display().to_string(),
        "--out-dir",
        &out.display().to_string(),
        "--state-dir",
        &state.display().to_string(),
        "--yes",
    ]);
    assert_eq!(r.code, 6, "{}\n{}", r.stdout, r.stderr);
    assert!(
        r.stdout.contains("확인이 필요합니다. 위에 적은 항목은"),
        "{}",
        r.stdout
    );
}

// ───────────────────────────── 판정 낱말 묶음 (`terms: adoption` · 코어 1.32.0)
//
// 칸 하나가 화면의 판정 낱말만 바꾼다 — 종료 코드는 칸이 없는 같은 룰과 같다. 칸이 없는 룰의 `verify` 문장은 여기서
// 처음 고정한다(그전에는 그 문장을 읽는 시험이 없었다).

/// 다 보지 못하는 점검 룰 — 본문 상한(1KB)에 걸려 YARA 를 재지 못한다(`verify_record.rs` 의 `yara_plugin` 과 같은
/// 길). 판정식이 그 규칙 하나라 결과를 갈랐고, 그래서 확인 필요가 아니라 *다 보지 못함*(6)이다.
fn unseen_plugin(base: &Path, adoption: bool) -> PathBuf {
    let root = base.join("tree");
    std::fs::create_dir_all(&root).expect("트리");
    // 표지 한 줄 + 4 KiB — 1KB 상한은 넘는다. 무해한 문자열이다.
    let probe = root.join("probe.txt");
    std::fs::write(
        &probe,
        format!("REMEDY-CHECK-YARA-MARKER\n{}\n", "x".repeat(4096)),
    )
    .expect("표지");
    let dir = base.join("plug");
    std::fs::create_dir_all(dir.join("rules")).expect("rules");
    std::fs::write(
        dir.join("rules").join("probe.yar"),
        "rule probe_marker { strings: $a = \"REMEDY-CHECK-YARA-MARKER\" condition: $a }\n",
    )
    .expect("룰");
    let (min_core, terms) = if adoption {
        ("1.32.0", "terms: adoption\n")
    } else {
        ("1.3.0", "")
    };
    let p = dir.join("plugin.yaml");
    std::fs::write(
        &p,
        format!(
            r#"schema_version: 1
id: check-unseen-test
version: 1.0.0
min_core: '{min_core}'
platforms: [windows, linux]
kind: check
{terms}name: {{ ko: '다 보지 못하는 점검 시험', en: 'unseen check test' }}
scan_roots: ['{root}']
subjects: [file]
collect_extra:
  - {{ path: '{probe}', max_size: 1KB }}
detect:
  - id: old
    subject: file
    where:
      - {{ field: path, op: ends_with, value: 'probe.txt' }}
      - {{ yara: 'rules/probe.yar:probe_marker' }}
verdict:
  require: 'old'
"#,
            root = root.display(),
            probe = probe.display()
        ),
    )
    .expect("plugin.yaml");
    p
}

/// `verify` 한 번 — `--run` 없이(치료 전 증거 없이) 다시 판정한다. 상태 폴더는 시험 폴더 안이다.
fn verify(base: &Path, plugin: &Path) -> Run {
    let state = base.join("state");
    run(&[
        "verify",
        "--plugin",
        &plugin.display().to_string(),
        "--state-dir",
        &state.display().to_string(),
    ])
}

/// 표준 출력과 표준 오류 어디에도 기본 묶음 · 치료의 판정 낱말이 없다.
fn speaks_adoption_only(r: &Run) {
    for (name, text) in [("stdout", &r.stdout), ("stderr", &r.stderr)] {
        assert!(
            !text.contains("취약"),
            "{name} 에 '취약' 이 남았다:\n{text}"
        );
        assert!(
            !text.to_lowercase().contains("vulnerab"),
            "{name} 에 'vulnerab' 이 남았다:\n{text}"
        );
    }
}

const ADOPTION_CANNOT_CONCLUDE: &str =
    "주의: 아래 까닭으로 '미적용 항목이 없다' 고 판단할 수 없습니다:";

#[test]
fn an_adoption_check_says_not_applied_when_it_finds() {
    let base = work("adopt-found");
    let root = tree(&base, true);
    let (r, _) = scan(&base, &adopted_plugin(&base, &root, true));
    assert_eq!(r.code, 2, "{}\n{}", r.stdout, r.stderr);
    assert!(
        r.stdout
            .contains("미적용 항목이 있습니다. 위에 적은 항목을 확인하십시오."),
        "{}",
        r.stdout
    );
    assert!(r.stdout.contains("· 미적용 1건"), "{}", r.stdout);
    speaks_adoption_only(&r);

    // 영어 화면도 같은 묶음이다.
    let p = base.join("plug").join("plugin.yaml");
    let out = base.join("out-en");
    std::fs::create_dir_all(&out).expect("out");
    let en = run_in(
        "en",
        &[
            "scan",
            "--plugin",
            &p.display().to_string(),
            "--out-dir",
            &out.display().to_string(),
        ],
    );
    assert_eq!(en.code, 2, "{}\n{}", en.stdout, en.stderr);
    assert!(
        en.stdout
            .contains("Some items are not applied. Review the items listed above."),
        "{}",
        en.stdout
    );
    assert!(en.stdout.contains("1 not applied"), "{}", en.stdout);
    speaks_adoption_only(&en);
}

#[test]
fn an_adoption_check_says_nothing_unapplied_when_clean() {
    let base = work("adopt-clean");
    let root = tree(&base, false);
    let (r, _) = scan(&base, &adopted_plugin(&base, &root, false));
    assert_eq!(r.code, 0, "{}\n{}", r.stdout, r.stderr);
    assert!(
        r.stdout.contains("미적용 항목을 찾지 못했습니다."),
        "{}",
        r.stdout
    );
    assert!(r.stdout.contains("· 미적용 0건"), "{}", r.stdout);
    speaks_adoption_only(&r);
}

#[test]
fn an_adoption_check_with_only_review_lines_says_review_needed() {
    let base = work("adopt-review");
    let root = tree(&base, false);
    let (r, _) = scan(&base, &adopted_plugin(&base, &root, true));
    assert_eq!(r.code, 6, "{}\n{}", r.stdout, r.stderr);
    assert!(
        r.stdout
            .contains("확인이 필요합니다. 위에 적은 항목은 적용 여부를 가릴 근거가 없습니다."),
        "{}",
        r.stdout
    );
    assert!(r.stderr.contains(ADOPTION_CANNOT_CONCLUDE), "{}", r.stderr);
    assert!(r.stderr.contains(&format!("- {WHY_KO}")), "{}", r.stderr);
    speaks_adoption_only(&r);
}

#[test]
fn an_adoption_check_that_could_not_see_everything_says_so() {
    let base = work("adopt-unseen");
    let (r, _) = scan(&base, &unseen_plugin(&base, true));
    assert_eq!(r.code, 6, "{}\n{}", r.stdout, r.stderr);
    assert!(
        r.stdout
            .contains("다 보지 못해 '미적용 항목이 없다' 를 말할 수 없습니다."),
        "{}",
        r.stdout
    );
    assert!(r.stderr.contains(ADOPTION_CANNOT_CONCLUDE), "{}", r.stderr);
    speaks_adoption_only(&r);

    // 칸이 없는 같은 룰은 전과 같은 문장이다.
    let base = work("plain-unseen");
    let (r, _) = scan(&base, &unseen_plugin(&base, false));
    assert_eq!(r.code, 6, "{}\n{}", r.stdout, r.stderr);
    assert!(
        r.stdout
            .contains("다 보지 못해 '취약하지 않다' 를 말할 수 없습니다."),
        "{}",
        r.stdout
    );
    assert!(
        r.stderr
            .contains("주의: 아래 까닭으로 '취약하지 않다' 고 판단할 수 없습니다:"),
        "{}",
        r.stderr
    );
}

/// 수집에서 잘리는 점검 룰 — 설정 파일 하나가 줄 상한(2,000줄 · `remedy-collect` 의 `MAX_LINES_PER_FILE`)을 넘는다.
/// `collect` 는 평가하지 않으므로 YARA 로 가르는 [`unseen_plugin`] 은 여기서 다 본 것(0)이다 — 잘림은 수집이 말한다.
fn long_config_plugin(base: &Path, adoption: bool) -> PathBuf {
    let root = base.join("tree");
    std::fs::create_dir_all(&root).expect("트리");
    let lines: String = (0..2001).map(|i| format!("k{i} = v\n")).collect();
    std::fs::write(root.join("big.conf"), lines).expect("설정 파일");
    let dir = base.join("plug");
    std::fs::create_dir_all(&dir).expect("플러그인 디렉터리");
    let (min_core, terms) = if adoption {
        ("1.32.0", "terms: adoption\n")
    } else {
        ("1.3.0", "")
    };
    let p = dir.join("plugin.yaml");
    std::fs::write(
        &p,
        format!(
            r#"schema_version: 1
id: check-collect-test
version: 1.0.0
min_core: '{min_core}'
platforms: [windows, linux]
kind: check
{terms}name: {{ ko: '수집이 잘리는 점검 시험', en: 'truncated collect test' }}
scan_roots: ['{root}']
subjects: [text_config]
detect:
  - id: old
    subject: text_config
    where:
      - {{ field: key, op: equals, value: 'old' }}
verdict:
  require: 'old'
"#,
            root = root.display()
        ),
    )
    .expect("plugin.yaml");
    p
}

#[test]
fn collect_alone_speaks_the_rules_words() {
    // `collect` 단독도 `주의` 머리를 룰의 묶음으로 고른다 — 종료 코드는 칸이 없는 같은 룰과 같다.
    let collect = |base: &Path, plugin: &Path| {
        run(&[
            "collect",
            "--plugin",
            &plugin.display().to_string(),
            "--out",
            &base.join("artifacts.json").display().to_string(),
        ])
    };
    let base = work("collect-adopt");
    let r = collect(&base, &long_config_plugin(&base, true));
    assert_eq!(r.code, 6, "{}\n{}", r.stdout, r.stderr);
    assert!(r.stderr.contains(ADOPTION_CANNOT_CONCLUDE), "{}", r.stderr);
    speaks_adoption_only(&r);

    let base = work("collect-plain");
    let r = collect(&base, &long_config_plugin(&base, false));
    assert_eq!(r.code, 6, "{}\n{}", r.stdout, r.stderr);
    assert!(
        r.stderr
            .contains("주의: 아래 까닭으로 '취약하지 않다' 고 판단할 수 없습니다:"),
        "{}",
        r.stderr
    );
}

#[test]
fn an_adoption_run_closes_with_its_own_words() {
    // `run` 은 마무리 표(`render_closing`)가 결과 줄을 짓는다 — 검사 화면과 같은 묶음이어야 한다.
    let base = work("adopt-run");
    let root = tree(&base, true);
    let p = adopted_plugin(&base, &root, false);
    let out = base.join("out");
    std::fs::create_dir_all(&out).expect("out");
    let state = base.join("state");
    let r = run(&[
        "run",
        "--plugin",
        &p.display().to_string(),
        "--out-dir",
        &out.display().to_string(),
        "--state-dir",
        &state.display().to_string(),
        "--yes",
    ]);
    assert_eq!(r.code, 2, "{}\n{}", r.stdout, r.stderr);
    assert!(
        r.stdout
            .contains("점검만 하는 룰이므로 바꿀 것이 없습니다."),
        "{}",
        r.stdout
    );
    let closing = r
        .stdout
        .lines()
        .find(|l| l.trim_start().starts_with("결과"))
        .unwrap_or_else(|| panic!("마무리 표의 결과 줄이 없다:\n{}", r.stdout));
    assert!(
        closing.ends_with("미적용 항목이 있습니다. 위에 적은 항목을 확인하십시오."),
        "{closing}"
    );
    speaks_adoption_only(&r);
}

#[test]
fn verify_speaks_the_rules_words() {
    // 0 · 2 · 6(확인 필요) · 6(다 보지 못함) — adoption 의 문장.
    let base = work("verify-adopt-clean");
    let root = tree(&base, false);
    let r = verify(&base, &adopted_plugin(&base, &root, false));
    assert_eq!(r.code, 0, "{}\n{}", r.stdout, r.stderr);
    assert!(
        r.stdout
            .contains("다시 점검했습니다. 미적용 항목을 찾지 못했습니다."),
        "{}",
        r.stdout
    );
    speaks_adoption_only(&r);

    let base = work("verify-adopt-found");
    let root = tree(&base, true);
    let r = verify(&base, &adopted_plugin(&base, &root, false));
    assert_eq!(r.code, 2, "{}\n{}", r.stdout, r.stderr);
    assert!(
        r.stderr
            .contains("여전히 미적용 항목이 있습니다. 같은 룰이 다시 판정했습니다."),
        "{}",
        r.stderr
    );
    // 둘째 줄은 두 점검 묶음이 함께 쓴다.
    assert!(
        r.stderr.contains(
            "이 룰은 바꾸지 않습니다. 조치가 실제로 적용됐는지 확인한 뒤 다시 점검하십시오."
        ),
        "{}",
        r.stderr
    );
    speaks_adoption_only(&r);

    let base = work("verify-adopt-review");
    let root = tree(&base, false);
    let r = verify(&base, &adopted_plugin(&base, &root, true));
    assert_eq!(r.code, 6, "{}\n{}", r.stdout, r.stderr);
    assert!(
        r.stderr.contains(
            "다시 점검했습니다. 판정은 서지 않았지만 위에 적은 항목은 적용 여부를 가릴 근거가 없습니다."
        ),
        "{}",
        r.stderr
    );
    speaks_adoption_only(&r);

    let base = work("verify-adopt-unseen");
    let r = verify(&base, &unseen_plugin(&base, true));
    assert_eq!(r.code, 6, "{}\n{}", r.stdout, r.stderr);
    assert!(
        r.stderr.contains(
            "점검을 마치지 못했습니다. 판정은 서지 않았지만 다 보지 못해 '미적용 항목이 없다' 를 말할 수 없습니다."
        ),
        "{}",
        r.stderr
    );
    speaks_adoption_only(&r);
}

#[test]
fn verify_without_terms_says_what_it_said_before() {
    // 칸이 없는 점검 룰의 `verify` 문장 — 1.31.0 의 글자 그대로(그때 이 문장을 읽는 시험이 없었다).
    let base = work("verify-plain-clean");
    let root = tree(&base, false);
    let r = verify(&base, &plugin(&base, &root, false));
    assert_eq!(r.code, 0, "{}\n{}", r.stdout, r.stderr);
    assert!(
        r.stdout
            .contains("다시 점검했습니다. 취약한 곳을 찾지 못했습니다."),
        "{}",
        r.stdout
    );
    assert!(r.stdout.contains("· 취약 0건"), "{}", r.stdout);

    let base = work("verify-plain-found");
    let root = tree(&base, true);
    let r = verify(&base, &plugin(&base, &root, false));
    assert_eq!(r.code, 2, "{}\n{}", r.stdout, r.stderr);
    assert!(
        r.stderr
            .contains("여전히 취약합니다. 같은 룰이 다시 판정했습니다."),
        "{}",
        r.stderr
    );
    assert!(
        r.stderr.contains(
            "이 룰은 바꾸지 않습니다. 조치가 실제로 적용됐는지 확인한 뒤 다시 점검하십시오."
        ),
        "{}",
        r.stderr
    );

    let base = work("verify-plain-review");
    let root = tree(&base, false);
    let r = verify(&base, &plugin(&base, &root, true));
    assert_eq!(r.code, 6, "{}\n{}", r.stdout, r.stderr);
    assert!(
        r.stderr.contains(
            "다시 점검했습니다. 판정은 서지 않았지만 위에 적은 항목은 '취약하지 않다' 를 가릴 근거가 없습니다."
        ),
        "{}",
        r.stderr
    );
    assert!(
        r.stderr
            .contains("주의: 아래 까닭으로 '취약하지 않다' 고 판단할 수 없습니다:"),
        "{}",
        r.stderr
    );

    let base = work("verify-plain-unseen");
    let r = verify(&base, &unseen_plugin(&base, false));
    assert_eq!(r.code, 6, "{}\n{}", r.stdout, r.stderr);
    assert!(
        r.stderr.contains(
            "점검을 마치지 못했습니다. 판정은 서지 않았지만 다 보지 못해 '취약하지 않다' 를 말할 수 없습니다."
        ),
        "{}",
        r.stderr
    );
}
