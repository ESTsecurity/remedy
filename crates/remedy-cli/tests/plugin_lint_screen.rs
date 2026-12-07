//! `plugin lint` 의 화면 — 실행 파일을 띄워 명령이 실제로 내는 줄(경로 줄 · 빈 줄 · 합계 줄까지)을 잰다
//! (목표 remedy_언어통일_콘솔안내 D6 · L4 · 2026-12-07).
//!
//! **한국어는 한 바이트도 바뀌지 않았다** — 리눅스 한국어 기준선의 I · L4 절(실제 회차의 화면)과 경로 줄 밖에서
//! 줄마다 같고 종료 코드도 같다. 영어는 같은 줄 수에 한글이 없다. 읽지 못한 파일 · 형태가 깨진 파일은 기대 줄과
//! 줄마다 견주되 OS 오류 문구(로케일의 것)와 serde 문구(라이브러리의 것)의 꼬리만 가린다.
//!
//! 같은 꼴로 다른 화면 둘도 잰다(2026-12-07) — 하위 명령이 빠진 줄과 `evaluate` 의 주의 줄(평가기가 두 말로 지은
//! 사유 · `scan.json` 은 그대로).

use remedy_sdk::i18n::Lang;
use std::path::{Path, PathBuf};
use std::process::Command;

const EXE: &str = env!("CARGO_BIN_EXE_remedy");

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn work(name: &str) -> PathBuf {
    let d = std::env::temp_dir()
        .join("remedy-cli-plugin-lint")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("작업 디렉터리");
    d
}

/// 앞뒤 빈 줄을 뺀 줄.
fn trimmed<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut v: Vec<String> = lines.map(str::to_string).collect();
    while v.first().is_some_and(|l| l.is_empty()) {
        v.remove(0);
    }
    while v.last().is_some_and(|l| l.is_empty()) {
        v.pop();
    }
    v
}

/// `REMEDY_LANG=<lang> remedy plugin lint <paths…>` — (종료 코드, 표준 출력의 줄). 기준선을 받은 조건으로 띄운다 —
/// 캡처는 `LANG=C.UTF-8` 이고 장식은 UTF-8 이다(`REMEDY_ASCII=0`). 로케일이 없는 리눅스 셸에서 `·` 가 `|` 로 접혀
/// 견줌이 깨지지 않게 한다.
fn plugin_lint(lang: &str, paths: &[&Path]) -> (i32, Vec<String>) {
    let out = Command::new(EXE)
        .args(["plugin", "lint"])
        .args(paths)
        .env("REMEDY_LANG", lang)
        .env("REMEDY_ASCII", "0")
        .env("LANG", "C.UTF-8")
        .output()
        .unwrap_or_else(|e| panic!("{EXE} 실행 실패: {e}"));
    let text = String::from_utf8(out.stdout).expect("표준 출력이 UTF-8 이 아니다");
    (out.status.code().unwrap_or(-1), trimmed(text.lines()))
}

fn has_hangul(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(c,
            '\u{1100}'..='\u{11FF}' | '\u{3130}'..='\u{318F}' | '\u{A960}'..='\u{A97F}'
            | '\u{AC00}'..='\u{D7A3}' | '\u{D7B0}'..='\u{D7FF}')
    })
}

/// 리눅스 한국어 기준선 한 절 — (줄, 종료 코드). 머리 다음부터 다음 머리 앞까지에서 시작 검사가 stderr 로 덧붙인
/// 코드서명 `알림:` 줄과 앞뒤 빈 줄을 빼고, 하네스의 `[exit=N]` 줄은 종료 코드로 읽는다.
fn baseline_section(id: &str) -> (Vec<String>, i32) {
    let text =
        std::fs::read_to_string(root().join("testbed/harness/baseline/console/console-linux.txt"))
            .expect("화면 기준선");
    let head = format!("########## {id}. ");
    let starts: Vec<usize> = text
        .lines()
        .enumerate()
        .filter(|(_, l)| l.starts_with(&head))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(starts.len(), 1, "절 {id} 의 머리: {starts:?}");
    let body: Vec<&str> = text
        .lines()
        .skip(starts[0] + 1)
        .take_while(|l| !l.starts_with("##########"))
        .filter(|l| !l.starts_with("알림: "))
        .collect();
    let exits: Vec<i32> = body
        .iter()
        .filter_map(|l| l.strip_prefix("[exit=")?.strip_suffix(']')?.parse().ok())
        .collect();
    assert_eq!(exits.len(), 1, "절 {id} 의 [exit=N]: {exits:?}");
    let lines = trimmed(body.into_iter().filter(|l| !l.starts_with("[exit=")));
    (lines, exits[0])
}

/// 기준선 I · L4 절이 lint 한 매니페스트 — (절, 이 기계의 경로). I 는 캡처의 `P=` 가 가리키는 픽스처(`/repo/` 는
/// 저장소 뿌리), L4 는 캡처가 그 자리에서 쓰는 `chk-bad.yaml` 원문을 그대로 작업 폴더에 쓴 것이다.
fn baseline_inputs(scratch: &str) -> Vec<(&'static str, PathBuf)> {
    let script = std::fs::read_to_string(root().join("testbed/harness/linux/capture-console.sh"))
        .expect("화면 캡처 스크립트");
    let p = script
        .lines()
        .find_map(|l| l.strip_prefix("P="))
        .expect("캡처의 P=");
    let fixture = root().join(p.strip_prefix("/repo/").expect("P 는 /repo/ 아래"));
    let open = "cat > \"$W/chk-bad.yaml\" <<'YAML'";
    let l4: String = script
        .lines()
        .skip_while(|l| *l != open)
        .skip(1)
        .take_while(|l| *l != "YAML")
        .map(|l| format!("{l}\n"))
        .collect();
    assert!(
        l4.contains("kind: check") && l4.contains("remediate:"),
        "캡처에서 chk-bad.yaml 을 찾지 못했다"
    );
    let bad = work(scratch).join("chk-bad.yaml");
    std::fs::write(&bad, l4).expect("chk-bad.yaml");
    vec![("I", fixture), ("L4", bad)]
}

/// 줄마다 같은가 — 다르면 첫 차이의 자리와 두 줄을 보인다.
fn assert_same_lines(what: &str, got: &[String], want: &[String]) {
    if let Some(i) = (0..got.len().max(want.len())).find(|&i| got.get(i) != want.get(i)) {
        panic!(
            "{what}: {}째 줄이 다르다 (나온 줄 {} · 기준선 {})\n  나온 줄: {:?}\n  기준선: {:?}",
            i + 1,
            got.len(),
            want.len(),
            got.get(i),
            want.get(i)
        );
    }
}

/// **한국어 `plugin lint` 는 리눅스 한국어 기준선의 I · L4 절 그대로다** — 경로 줄은 이 기계의 경로라 따로 보고,
/// 그 아래(문제 줄 · 쓸 수 있는 것 · 근거 · 파일별 집계 · 빈 줄 · 합계 줄)는 줄마다, 종료 코드는 값으로 견준다.
#[test]
fn korean_plugin_lint_is_the_screen_the_linux_baseline_holds() {
    for (id, path) in baseline_inputs("ko") {
        let (want, want_code) = baseline_section(id);
        let (code, got) = plugin_lint("ko", &[&path]);
        assert!(want.len() > 3, "{id} 의 기준선이 비었다: {want:?}");
        assert_eq!(
            got.first().map(String::as_str),
            path.to_str(),
            "{id} 의 경로 줄"
        );
        assert_same_lines(&format!("console-linux.txt {id}"), &got[1..], &want[1..]);
        assert_eq!(code, want_code, "{id} 의 종료 코드");
    }
}

/// **영어 `plugin lint` 에 한글이 없다**(L4) — 같은 매니페스트가 한국어와 같은 줄 수 · 같은 종료 코드로 나오고,
/// 판정이 공허하지 않게 한국어 쪽에는 한글이 있다.
#[test]
fn english_plugin_lint_has_no_hangul() {
    for (id, path) in baseline_inputs("en") {
        let (ko_code, ko) = plugin_lint("ko", &[&path]);
        let (en_code, en) = plugin_lint("en", &[&path]);
        assert!(ko[1..].iter().any(|l| has_hangul(l)), "{id}: {ko:?}");
        assert_eq!(en.len(), ko.len(), "{id}: {en:?}");
        assert_eq!(en_code, ko_code, "{id} 의 종료 코드");
        if let Some(l) = en[1..].iter().find(|l| has_hangul(l)) {
            panic!("영어 plugin lint({id})에 한글이 있다: {l}");
        }
    }
}

/// 형태가 깨진 매니페스트 — where 술어에 모르는 칸(`foo`)이 있다. serde 는 꼴로 갈리는 조건식이라 무엇이 틀렸는지
/// 말하지 않고, 화면이 원문을 다시 읽어 힌트 줄(`      → …`)로 그 칸을 짚는다.
const HINTED: &str = "schema_version: 1
id: hint-probe
version: 1.0.0
min_core: \"1.0.0\"
platforms: [linux]
name: { ko: \"힌트 시험\", en: \"Hint probe\" }
scan_roots: [\"/etc/hint-probe\"]
subjects: [file]
detect:
  - id: probe
    subject: file
    where:
      - { field: path, op: equals, value: x, foo: 1 }
verdict:
  require: probe
";

/// 그 꼬리표로 시작하는 줄의 꼬리를 `…` 로 가린다 — 읽지 못한 파일의 OS 오류 문구(로케일의 것)와 스키마 오류의
/// serde 문구(라이브러리의 것)만 가린다. 꼬리가 비었으면 멈춘다.
fn masked(lines: &[String], prefixes: &[&str]) -> Vec<String> {
    lines
        .iter()
        .map(|l| match prefixes.iter().find(|p| l.starts_with(**p)) {
            Some(p) => {
                assert!(l.len() > p.len(), "꼬리가 비었다: {l:?}");
                format!("{p}…")
            }
            None => l.clone(),
        })
        .collect()
}

/// 세 파일(없는 파일 · 모르는 칸 · 힌트를 부르는 술어)을 한 번에 lint 한 화면의 기대 줄 — 파일 사이 빈 줄, 8칸
/// 들여쓴 유효값 줄, 6칸 들여쓴 힌트 줄까지. 가린 꼬리는 `…` 다.
fn frame_lines(
    lang: Lang,
    paths: [&Path; 3],
    tags: [&str; 3],
    hint: &str,
    total: &str,
) -> Vec<String> {
    let [unreadable, schema, options] = tags;
    let valid: Vec<String> = remedy_sdk::lint::valid_values(lang)
        .lines()
        .map(|l| format!("        {l}"))
        .collect();
    assert_eq!(valid.len(), 3, "유효값 줄: {valid:?}");
    let path = |p: &Path| p.to_str().expect("경로").to_string();
    let mut want = vec![
        path(paths[0]),
        format!("{unreadable}…"),
        String::new(),
        path(paths[1]),
        format!("{schema}…"),
        options.to_string(),
    ];
    want.extend(valid.iter().cloned());
    want.extend([
        String::new(),
        path(paths[2]),
        format!("{schema}…"),
        hint.to_string(),
        options.to_string(),
    ]);
    want.extend(valid);
    want.extend([String::new(), total.to_string()]);
    want
}

/// **읽지 못한 파일 · 형태가 깨진 매니페스트의 틀** — 세 파일을 한 번에 lint 한 표준 출력을 기대 줄과 줄마다
/// 견준다(가리는 것은 OS 오류 꼬리와 serde 문구 꼬리뿐). 영어는 같은 줄 수 · 같은 빈 줄 자리이고, OS 오류 줄
/// 밖에 한글이 없다 — 힌트 줄(`schema_hints`)도 영어다.
#[test]
fn unreadable_and_broken_files_keep_the_frame() {
    let d = work("frame");
    let missing = d.join("missing.yaml");
    let broken = d.join("broken.yaml");
    let hinted = d.join("hinted.yaml");
    std::fs::write(&broken, "schema_version: 1\nno_such_field: 1\n").expect("broken.yaml");
    std::fs::write(&hinted, HINTED).expect("hinted.yaml");
    let paths = [missing.as_path(), broken.as_path(), hinted.as_path()];
    let ko_hint =
        "      → detect[0] ('probe').where[0]: 모르는 칸 'foo' — 필드 술어는 field · op · value 만 쓴다";
    let en_hint =
        "      → detect[0] ('probe').where[0]: unknown key 'foo' — a field predicate uses \
                   only field · op · value";

    let ko_tags = [
        "  오류 읽을 수 없습니다: ",
        "  오류 스키마: ",
        "      쓸 수 있는 것:",
    ];
    let (code, ko) = plugin_lint("ko", &paths);
    assert_eq!(code, 4, "사용법 · 입력 오류여야 한다\n{ko:#?}");
    assert_same_lines(
        "한국어 plugin lint 의 틀",
        &masked(&ko, &ko_tags[..2]),
        &frame_lines(
            Lang::Ko,
            paths,
            ko_tags,
            ko_hint,
            "합계: 오류 2 · 경고 0 · 읽지 못한 파일 1",
        ),
    );

    let en_tags = [
        "  Error cannot read the file: ",
        "  Error schema: ",
        "      Options:",
    ];
    let (code, en) = plugin_lint("en", &paths);
    assert_eq!(code, 4, "en: 사용법 · 입력 오류여야 한다\n{en:#?}");
    assert_same_lines(
        "영어 plugin lint 의 틀",
        &masked(&en, &en_tags[..2]),
        &frame_lines(
            Lang::En,
            paths,
            en_tags,
            en_hint,
            "Total: Errors 2 · Warnings 0 · Unreadable files 1",
        ),
    );
    assert_eq!(en.len(), ko.len(), "영어와 한국어의 줄 수");
    for (i, (e, k)) in en.iter().zip(&ko).enumerate() {
        assert_eq!(e.is_empty(), k.is_empty(), "{}째 줄의 빈 줄 자리", i + 1);
        if has_hangul(e) && !e.starts_with(en_tags[0]) {
            panic!("영어 plugin lint 의 틀에 한글이 있다({}째 줄): {e}", i + 1);
        }
    }
}

/// **형태가 깨진 매니페스트의 역직렬화 문구도 화면의 언어로 나온다** — 폐기된 subject · 모르는 subject · 값 없는
/// `product` · `added` 는 serde 가 아니라 이 저장소가 짓는 문구다(`plugin lint` 가 `오류 스키마:` 줄에 그대로
/// 싣는다). 파일마다 따로 lint 해 경로 줄 밖을 본다 — 영어에는 한글이 없고, 한국어에는 그 문구가 있다.
#[test]
fn schema_errors_this_repository_writes_follow_the_language() {
    let d = work("schema-errors");
    let base = HINTED.replace(", foo: 1", "");
    let cases = [
        (
            "retired.yaml",
            base.replace("subjects: [file]", "subjects: [file, network_conn]"),
            "카탈로그에서 빠졌다",
            "was removed from the catalog",
        ),
        (
            "unknown.yaml",
            base.replace("subjects: [file]", "subjects: [file, netwrok_conn]"),
            "모르는 subject 'netwrok_conn'",
            "unknown subject 'netwrok_conn'",
        ),
        (
            "product.yaml",
            base.replace("platforms:", "kind: check\nproduct: ~\nplatforms:"),
            "product 를 적었으면 제품 이름이 있어야 한다",
            "product needs a product name",
        ),
        (
            "added.yaml",
            base.replace("platforms:", "added: ~\nplatforms:"),
            "added 를 적었으면 날짜(YYYY-MM-DD)가 있어야 한다",
            "added needs a date (YYYY-MM-DD)",
        ),
    ];
    for (name, yaml, ko_says, en_says) in cases {
        let path = d.join(name);
        std::fs::write(&path, &yaml).expect(name);
        let (ko_code, ko) = plugin_lint("ko", &[&path]);
        let (en_code, en) = plugin_lint("en", &[&path]);
        assert_eq!((ko_code, en_code), (4, 4), "{name}: {ko:#?}\n{en:#?}");
        assert!(
            ko[1..].iter().any(|l| l.contains(ko_says)),
            "{name}: 한국어에 '{ko_says}' 가 없다: {ko:#?}"
        );
        assert!(
            en[1..].iter().any(|l| l.contains(en_says)),
            "{name}: 영어에 '{en_says}' 가 없다: {en:#?}"
        );
        assert_eq!(en.len(), ko.len(), "{name}: 영어와 한국어의 줄 수");
        if let Some(l) = en[1..].iter().find(|l| has_hangul(l)) {
            panic!("영어 plugin lint({name})에 한글이 있다: {l}");
        }
    }
}

// ─────────────────────────────────────────── 같은 꼴로 재는 다른 화면 (2026-12-07 · L4)

/// `REMEDY_LANG=<lang> remedy <args…>` — (종료 코드, 표준 출력, 표준 오류). [`plugin_lint`] 와 같은 조건으로 띄운다.
/// 관리자 문은 시험이 넘긴다(`REMEDY_ELEVATION=yes` — 다른 통합 시험과 같다).
fn remedy(lang: &str, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(EXE)
        .args(args)
        .env("REMEDY_LANG", lang)
        .env("REMEDY_ASCII", "0")
        .env("LANG", "C.UTF-8")
        .env("REMEDY_ELEVATION", "yes")
        .output()
        .unwrap_or_else(|e| panic!("{EXE} 실행 실패: {e}"));
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8(out.stdout).expect("표준 출력이 UTF-8 이 아니다"),
        String::from_utf8(out.stderr).expect("표준 오류가 UTF-8 이 아니다"),
    )
}

/// **하위 명령이 빠진 줄의 영어는 `Options:` 다** — `plugin <모르는 것>` 의 줄(`Options: lint · verify`)과 같은 꼬리표.
/// 한국어는 바뀌기 전 글 그대로이고 종료 코드는 둘 다 4 다.
#[test]
fn a_missing_subcommand_names_the_options_in_both_languages() {
    let cases = [
        (
            "allowlist",
            "allowlist 뒤에 하위 명령이 필요합니다. 쓸 수 있는 것: verify · import",
            "allowlist needs a subcommand. Options: verify · import",
        ),
        (
            "revocation",
            "revocation 뒤에 하위 명령이 필요합니다. 쓸 수 있는 것: verify · import",
            "revocation needs a subcommand. Options: verify · import",
        ),
        (
            "plugin",
            "plugin 뒤에 하위 명령이 필요합니다. 쓸 수 있는 것: lint · verify",
            "plugin needs a subcommand. Options: lint · verify",
        ),
    ];
    for (cmd, ko_line, en_line) in cases {
        let (ko_code, _, ko) = remedy("ko", &[cmd]);
        let (en_code, en_out, en) = remedy("en", &[cmd]);
        assert_eq!((ko_code, en_code), (4, 4), "{cmd}\n{ko}\n{en}");
        assert!(ko.lines().any(|l| l == ko_line), "{cmd}: {ko}");
        assert!(en.lines().any(|l| l == en_line), "{cmd}: {en}");
        assert!(
            !has_hangul(&en) && !has_hangul(&en_out),
            "{cmd}: 영어 화면에 한글\n{en_out}\n{en}"
        );
    }
}

/// 버전을 견주지 못하는 값(`8.2.28-1ubuntu1` — 리눅스 기준선 L5 의 값)과 이 코어가 채우지 않는 필드(`streams`)를
/// 함께 보는 점검 룰. 두 OS 모두 돈다.
fn notes_rule(root: &Path) -> String {
    format!(
        "schema_version: 1
id: english-notes
version: 1.0.0
min_core: '1.0.0'
platforms: [windows, linux]
kind: check
name: {{ ko: '주의 줄 시험', en: 'note lines probe' }}
scan_roots: ['{root}']
subjects: [text_config, file]
detect:
  - id: old
    subject: text_config
    where:
      all:
        - {{ field: key,   op: equals,     value: 'engine_version' }}
        - {{ field: value, op: version_lt, value: '8.2.29' }}
  - id: ads
    subject: file
    where: [{{ field: streams, op: contains, value: 'Zone.Identifier' }}]
verdict:
  require: 'old or ads'
",
        root = root.display().to_string().replace('\\', "/")
    )
}

/// **evaluate 의 주의 줄이 화면 언어를 따르고 `scan.json` 은 그대로다**(L4) — 버전을 견주지 못한 사유와 채우지 않는
/// 필드의 사유. 한국어 줄은 바뀌기 전 글 그대로다(버전 줄은 리눅스 한국어 기준선 L5 의 줄과 같다). 영어 화면(표준
/// 출력 · 표준 오류)에는 한글이 없고 종료 코드는 같다. 두 언어가 쓴 `scan.json` 은 바이트가 같고, 사유는 한국어
/// 한 벌이며 영어 짝은 실리지 않는다.
#[test]
fn evaluate_notes_follow_the_screen_language_and_scan_json_stays() {
    let d = work("evaluate-notes");
    let root = d.join("tree");
    std::fs::create_dir_all(&root).expect("트리");
    std::fs::write(
        root.join("engine.ini"),
        "[core]\nengine_version=8.2.28-1ubuntu1\n",
    )
    .expect("engine.ini");
    let rule = d.join("rule.yaml");
    std::fs::write(&rule, notes_rule(&root)).expect("rule.yaml");
    let s = |p: &Path| p.to_str().expect("경로").to_string();
    let out = d.join("out");
    let (code, stdout, stderr) = remedy(
        "ko",
        &[
            "scan",
            "--plugin",
            &s(&rule),
            "--out-dir",
            &s(&out),
            "--state-dir",
            &s(&d.join("state")),
        ],
    );
    assert_eq!(code, 6, "버전을 견주지 못했다 — 6\n{stdout}\n{stderr}");

    let artifacts = s(&out.join("artifacts.json"));
    let evaluate = |lang: &str| {
        let scan = d.join(format!("scan-{lang}.json"));
        let (code, stdout, stderr) = remedy(
            lang,
            &[
                "evaluate",
                "--artifacts",
                &artifacts,
                "--plugin",
                &s(&rule),
                "--out",
                &s(&scan),
            ],
        );
        let json = std::fs::read(&scan).expect("scan.json");
        (code, stdout, stderr, json)
    };
    let (ko_code, ko_out, ko, ko_json) = evaluate("ko");
    let (en_code, en_out, en, en_json) = evaluate("en");
    assert_eq!((ko_code, en_code), (6, 6), "{ko}\n{en}");

    // 한국어 — 바뀌기 전 글 그대로. 줄은 정렬돼 나온다.
    let (want_version, _) = baseline_section("L5");
    let want_version: Vec<&String> = want_version
        .iter()
        .filter(|l| l.starts_with("  주의 'value'"))
        .collect();
    assert_eq!(
        want_version.len(),
        1,
        "기준선 L5 의 버전 줄: {want_version:?}"
    );
    let streams = remedy_sdk::catalog::Subject::NOT_POPULATED_YET
        .iter()
        .find(|(_, f, _, _)| *f == "streams")
        .map(|(_, _, _, w)| w.ko())
        .expect("카탈로그의 이유");
    let want_ko = vec![
        format!(
            "  주의 'ads' 가 'streams' 를 보는데 이 코어는 그 필드를 채우지 않습니다 — 이 술어는 언제나 거짓입니다. \
             {streams}"
        ),
        want_version[0].clone(),
    ];
    let ko_notes: Vec<String> = ko
        .lines()
        .filter(|l| l.starts_with("  주의 "))
        .map(str::to_string)
        .collect();
    assert_same_lines("한국어 evaluate 의 주의 줄", &ko_notes, &want_ko);

    // 영어 — 같은 수의 주의 줄 · 한글 0(입력 값은 모두 ASCII 다).
    let en_notes: Vec<&str> = en.lines().filter(|l| l.starts_with("  Note ")).collect();
    assert_eq!(en_notes.len(), 2, "{en}");
    assert!(
        en_notes[0].starts_with("  Note Detect rule 'ads' looks at 'streams'"),
        "{en}"
    );
    assert!(
        en_notes[1].starts_with(
            "  Note The value '8.2.28-1ubuntu1' of 'value' could not be read as a version — version_lt "
        ),
        "{en}"
    );
    if let Some(l) = en_out.lines().chain(en.lines()).find(|l| has_hangul(l)) {
        panic!("영어 evaluate 화면에 한글이 있다: {l}");
    }
    assert!(ko_out.lines().chain(ko.lines()).any(has_hangul));

    // scan.json — 두 언어가 같은 바이트 · 사유는 한국어 한 벌 · 영어 짝 없음.
    assert!(ko_json == en_json, "화면 언어에 따라 scan.json 이 달라졌다");
    let v: serde_json::Value = serde_json::from_slice(&ko_json).expect("scan.json");
    let issues: Vec<&str> = v["issues"]
        .as_array()
        .expect("issues")
        .iter()
        .map(|i| i.as_str().expect("문자열"))
        .collect();
    let want_issues: Vec<&str> = want_ko
        .iter()
        .map(|l| l.strip_prefix("  주의 ").expect("꼬리표"))
        .collect();
    assert_eq!(issues, want_issues);
    let text = String::from_utf8(ko_json).expect("UTF-8");
    assert!(
        !text.contains("issues_en")
            && !text.contains("could not be read")
            && !text.contains("Detect rule"),
        "scan.json 에 영어 짝이 실렸다"
    );
    let _ = std::fs::remove_dir_all(&d);
}
