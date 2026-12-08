//! `plugin lint` 의 화면 — 실행 파일을 띄워 명령이 실제로 내는 줄(경로 줄 · 빈 줄 · 합계 줄까지)을 잰다
//! (목표 remedy_언어통일_콘솔안내 D6 · L4 · 2026-12-07).
//!
//! **한국어는 한 바이트도 바뀌지 않았다** — 리눅스 한국어 기준선의 I · L4 절(실제 회차의 화면)과 경로 줄 밖에서
//! 줄마다 같고 종료 코드도 같다. 영어는 같은 줄 수에 한글이 없다. 읽지 못한 파일 · 형태가 깨진 파일은 기대 줄과
//! 줄마다 견주되 OS 오류 문구(로케일의 것)와 serde 문구(라이브러리의 것)의 꼬리만 가린다.
//!
//! 같은 꼴로 다른 화면 둘도 잰다(2026-12-07) — 하위 명령이 빠진 줄과 `evaluate` 의 주의 줄(평가기가 두 말로 지은
//! 사유 · `scan.json` 은 그대로). 평가기의 나머지 줄(YARA 를 평가하지 못함 · capture 의 까닭 · 그룹의 제외 사유 ·
//! 평가를 멈추는 오류)과 `plugin verify` 의 성공 화면도 같은 꼴이다. `plugin verify` 의 실패 갈래 · 허용 목록 ·
//! 폐기 목록 화면과 `collect` · `plan` 의 완료 줄도 같은 꼴로 잰다(2026-12-08 — 쓴 파일은 두 언어에서 같다).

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
        !text.contains("lines_en")
            && !text.contains("could not be read")
            && !text.contains("Detect rule"),
        "scan.json 에 영어 짝이 실렸다"
    );
    let _ = std::fs::remove_dir_all(&d);
}

// ─────────────────────────────────────────── 평가기의 나머지 줄 · 룰 서명 확인 (2026-12-07 · L4)
//
// 평가기의 나머지 한국어(YARA 를 평가하지 못함 · capture 의 까닭 · 그룹의 제외 사유 · 평가를 멈추는 오류)와
// `plugin verify` 의 성공 화면을 실행 파일로 잰다. 한국어 줄은 바뀌기 전 글(손으로 적은 기대)이고, 영어 화면(표준
// 출력 · 표준 오류)에는 제품이 지은 한글이 없다 — 되풀이된 작업 폴더 경로는 빼고 본다(임시 폴더가 한글이어도 재는
// 것이 같게).

/// 작업 폴더 경로를 지운 글 — 경로는 입력의 되풀이라 화면 언어와 무관하다.
fn without_paths(text: &str, d: &Path) -> String {
    let full = d.display().to_string();
    text.replace(&full, "<D>")
        .replace(&full.replace('\\', "/"), "<D>")
}

/// 영어 화면에 한글이 없다 — 작업 폴더 경로만 빼고.
fn assert_no_hangul(what: &str, out: &str, err: &str, d: &Path) {
    for l in without_paths(out, d)
        .lines()
        .chain(without_paths(err, d).lines())
    {
        assert!(!has_hangul(l), "{what}: 영어 화면에 한글이 있다: {l}");
    }
}

/// 한 언어의 `evaluate` — (종료 코드, 표준 출력, 표준 오류, scan.json — 평가에서 멈췄으면 없다).
type Evaluated = (i32, String, String, Option<Vec<u8>>);

/// [`evaluate_langs`] 에 scan.json 이 있어야 하는 것 — (작업 폴더, 한국어 (종료 코드, 출력, 오류, scan.json), 영어
/// 같은 것).
#[allow(clippy::type_complexity)]
fn evaluate_both(
    name: &str,
    detect: &str,
    require: &str,
    extra: &[&str],
) -> (
    PathBuf,
    (i32, String, String, Vec<u8>),
    (i32, String, String, Vec<u8>),
) {
    let (d, ko, en) = evaluate_langs(name, detect, require, extra);
    let json = |(code, out, err, json): Evaluated| {
        let json = json.unwrap_or_else(|| panic!("scan.json 이 없다 — 종료 {code}\n{out}\n{err}"));
        (code, out, err, json)
    };
    (d, json(ko), json(en))
}

/// 트리(`a.js` 하나)와 룰 폴더(`plugin.yaml` + `rules/a.yar`)를 만들고 `collect` 로 스냅샷을 뜬 뒤 두 언어로 같은
/// 스냅샷을 `evaluate` 한다 — (작업 폴더, 한국어, 영어). 스냅샷은 평가하지 않는 `collect` 로 뜬다 — 평가에서 멈추는
/// 룰도 스냅샷은 남는다(`scan` 은 평가까지 해 멈추면 스냅샷을 쓰지 않는다).
fn evaluate_langs(
    name: &str,
    detect: &str,
    require: &str,
    extra: &[&str],
) -> (PathBuf, Evaluated, Evaluated) {
    let d = work(name);
    let tree = d.join("tree");
    std::fs::create_dir_all(&tree).expect("트리");
    std::fs::write(tree.join("a.js"), "var x = 1;\n").expect("a.js");
    let plugin = d.join("plugin");
    std::fs::create_dir_all(plugin.join("rules")).expect("룰 폴더");
    std::fs::write(
        plugin.join("rules").join("a.yar"),
        "rule marker { strings: $m = \"REMEDY-MARKER\" ascii condition: $m }\n",
    )
    .expect("a.yar");
    let rule = plugin.join("plugin.yaml");
    std::fs::write(
        &rule,
        format!(
            "schema_version: 1
id: english-rest
version: 1.0.0
min_core: '1.0.0'
platforms: [windows, linux]
name: {{ ko: '나머지 줄 시험', en: 'remaining lines probe' }}
scan_roots: ['{root}']
subjects: [file]
detect:
{detect}
verdict:
  require: '{require}'
",
            root = tree.display().to_string().replace('\\', "/")
        ),
    )
    .expect("plugin.yaml");
    let s = |p: &Path| p.to_str().expect("경로").to_string();
    let artifacts = d.join("artifacts.json");
    let (_, stdout, stderr) = remedy(
        "ko",
        &["collect", "--plugin", &s(&rule), "--out", &s(&artifacts)],
    );
    assert!(artifacts.is_file(), "스냅샷이 없다\n{stdout}\n{stderr}");
    let evaluate = |lang: &str| {
        let scan = d.join(format!("scan-{lang}.json"));
        let mut args = vec![
            "evaluate".to_string(),
            "--artifacts".into(),
            s(&artifacts),
            "--plugin".into(),
            s(&rule),
            "--out".into(),
            s(&scan),
        ];
        args.extend(extra.iter().map(|a| a.to_string()));
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let (code, stdout, stderr) = remedy(lang, &args);
        (code, stdout, stderr, std::fs::read(&scan).ok())
    };
    let ko = evaluate("ko");
    let en = evaluate("en");
    (d, ko, en)
}

/// 두 언어의 `evaluate` 가 같은 종료 코드 · 같은 scan.json 바이트이고, 한국어 화면에 그 줄이 그대로 있고, 영어
/// 화면에 그 짝이 있고 한글이 없다.
#[allow(clippy::too_many_arguments)]
fn assert_evaluate_line(
    what: &str,
    d: &Path,
    ko: &(i32, String, String, Vec<u8>),
    en: &(i32, String, String, Vec<u8>),
    ko_line: &str,
    en_line: &str,
    en_fragment: &str,
) {
    assert_eq!(ko.0, en.0, "{what}: 종료 코드\n{}\n{}", ko.2, en.2);
    assert!(
        ko.3 == en.3,
        "{what}: 화면 언어에 따라 scan.json 이 달라졌다"
    );
    let ko_text = format!("{}{}", ko.1, ko.2);
    let en_text = format!("{}{}", en.1, en.2);
    assert!(
        ko_text.lines().any(|l| l == ko_line),
        "{what}: 한국어 줄이 없다 — {ko_line}\n{ko_text}"
    );
    assert!(
        en_text.lines().any(|l| l == en_line),
        "{what}: 영어 줄이 없다 — {en_line}\n{en_text}"
    );
    assert_no_hangul(what, &en.1, &en.2, d);
    let json = String::from_utf8(ko.3.clone()).expect("UTF-8");
    assert!(en_line.contains(en_fragment), "{what}: 조각 {en_fragment}");
    assert!(
        !json.contains("lines_en") && !json.contains(en_fragment),
        "{what}: scan.json 에 영어 짝이 실렸다"
    );
}

/// **YARA 를 평가하지 못한 줄**(본문 없음)이 화면 언어를 따르고 scan.json 은 그대로다 — 종료 6.
#[test]
fn evaluate_unevaluated_yara_line_follows_the_screen_language() {
    let (d, ko, en) = evaluate_both(
        "evaluate-yara",
        "  - id: hit
    subject: file
    where:
      - { yara: 'rules/a.yar:marker' }",
        "hit",
        &[],
    );
    assert_eq!(ko.0, 6, "재지 못한 YARA — 6\n{}", ko.2);
    assert_evaluate_line(
        "YARA",
        &d,
        &ko,
        &en,
        "  주의 'rules/a.yar:marker' 를 평가하지 못했습니다 — 이 관찰에 'content_ref' 가 없습니다",
        "  Note 'rules/a.yar:marker' could not be evaluated — this record has no 'content_ref'",
        "could not be evaluated",
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// **capture 의 까닭**(`hex_decode` 가 16진수가 아닌 값을 받음)이 화면 언어를 따른다.
#[test]
fn evaluate_capture_line_follows_the_screen_language() {
    let (d, ko, en) = evaluate_both(
        "evaluate-capture",
        "  - id: hit
    subject: file
    where:
      - { field: path, op: ends_with, value: 'a.js' }
    capture:
      c: 'path | basename | hex_decode'",
        "hit",
        &[],
    );
    assert_evaluate_line(
        "capture",
        &d,
        &ko,
        &en,
        "  주의 규칙 'hit' 의 capture 'c': hex_decode: 16진수가 아닙니다",
        "  Note Capture 'c' of detect rule 'hit': hex_decode: not hexadecimal",
        "not hexadecimal",
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// **그룹의 제외 사유**(`--verbose`)가 화면 언어를 따르고 scan.json 의 `excluded_reason` 은 한국어 그대로다 — 자식
/// 규칙의 `from` 이 트리의 부모 폴더(상한 밖)를 가리킨다.
#[test]
fn evaluate_exclusion_line_follows_the_screen_language() {
    let (d, ko, en) = evaluate_both(
        "evaluate-exclusion",
        "  - id: p
    subject: file
    where:
      - { field: path, op: ends_with, value: 'a.js' }
    capture:
      d1: 'path | dirname'
      d2: '${d1} | dirname'
  - id: c
    subject: file
    from: '${p.d2}'
    where:
      - { field: path, op: ends_with, value: 'a.js' }",
        "p and c",
        &["--verbose"],
    );
    let v: serde_json::Value = serde_json::from_slice(&ko.3).expect("scan.json");
    let g = &v["groups"][0];
    let outside = g["captures"]["p.d2"].as_str().expect("파생 경로");
    let ko_reason = format!("규칙 'c' 의 파생 경로 '{outside}' 가 scan_roots 밖입니다");
    assert_eq!(g["excluded_reason"].as_str(), Some(ko_reason.as_str()));
    assert_evaluate_line(
        "제외",
        &d,
        &ko,
        &en,
        &format!("  그룹 g0 제외: {ko_reason}"),
        &format!(
            "  group g0 excluded: The derived path '{outside}' of detect rule 'c' is outside scan_roots"
        ),
        "is outside scan_roots",
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// **평가를 멈추는 오류**(`verdict.require` 의 문법 오류 — 매니페스트 확인은 지나고 평가에서 멈춘다)가 화면 언어를
/// 따른다 — 종료 4 · scan.json 없음. 한국어 줄은 바뀌기 전 실행 파일이 낸 글 그대로다.
#[test]
fn evaluate_stop_error_follows_the_screen_language() {
    let (d, ko, en) = evaluate_langs(
        "evaluate-stop",
        "  - id: hit
    subject: file
    where:
      - { field: path, op: ends_with, value: 'a.js' }",
        "hit hit",
        &[],
    );
    assert_eq!(
        (ko.0, en.0),
        (4, 4),
        "평가에서 멈춤 — 4\n{}\n{}",
        ko.2,
        en.2
    );
    assert!(
        ko.3.is_none() && en.3.is_none(),
        "멈춘 평가가 scan.json 을 썼다"
    );
    let ko_line =
        "실패: 평가 실패: verdict.require 문법 오류: 끝까지 읽지 못했습니다 (1번째 토큰에서 멈춤)";
    assert!(
        ko.2.lines().any(|l| l == ko_line),
        "한국어 줄이 없다 — {ko_line}\n{}",
        ko.2
    );
    let en_line =
        "Error: evaluation failed: verdict.require syntax error: could not read to the end \
         (stopped at token 1)";
    assert!(
        en.2.lines().any(|l| l == en_line),
        "영어 줄이 없다 — {en_line}\n{}",
        en.2
    );
    assert_no_hangul("평가 멈춤", &en.1, &en.2, &d);
    let _ = std::fs::remove_dir_all(&d);
}

/// 서명한 룰 폴더(`plugin.yaml` 하나)와 공개키 · 상태 폴더 — 시험이 키쌍을 만들어 `cargo xtask sign` 과 같은 꼴로
/// 서명한다(`tests/net_launch.rs`). `listed` 면 다른 룰을 겨누는 폐기 목록(serial 1)을 같은 키로 서명해 둔다.
fn signed_plugin(name: &str, listed: bool) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let d = work(name);
    let dir = d.join("verify-demo");
    let state = d.join("state");
    std::fs::create_dir_all(&dir).expect("룰 폴더");
    std::fs::create_dir_all(&state).expect("상태 폴더");
    std::fs::write(
        dir.join("plugin.yaml"),
        "schema_version: 1\nid: verify-demo\nversion: 1.0.0\nmin_core: '1.0.0'\n\
         platforms: [windows, linux]\nname: { en: 'verify demo' }\nscan_roots: []\nsubjects: []\n\
         detect: []\n",
    )
    .expect("plugin.yaml");
    let kp = minisign::KeyPair::generate_unencrypted_keypair().expect("키쌍");
    let tree = remedy_trust::collect(&dir).expect("트리");
    let manifest = remedy_trust::Manifest::render(&tree);
    let comment =
        remedy_trust::TrustedComment::render("verify-demo", "1.0.0", "2026-11-10T00:00:00Z");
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
    if listed {
        let entries = [remedy_trust::revocation::Entry {
            plugin: "other-plugin".into(),
            below: None,
            exact: Some("1.0.0".into()),
            reason: "lab reason".into(),
        }];
        let body = remedy_trust::revocation::render_body(&entries).expect("본문");
        let comment = remedy_trust::revocation::render_comment(1, "2026-11-17T00:00:00Z");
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
        std::fs::write(state.join(remedy_trust::revocation::LIST_FILE), text).expect("목록");
    }
    let pk = d.join("pub.key");
    std::fs::write(&pk, kp.pk.to_box().expect("공개키 상자").to_string()).expect("공개키");
    (d, dir, pk, state)
}

/// **룰 서명 확인의 성공 화면이 화면 언어를 따른다**(메뉴의 '룰 서명 확인' 이 이 화면을 보인다) — 폐기 목록이
/// 없을 때와 다른 룰만 겨누는 목록이 있을 때. 한국어는 바뀌기 전 글 그대로이고, 영어 꼬리표는 값이 한 열에 서게
/// 채우며 한글이 없다. 끝줄 풀이(`NO_REVOCATION_YET`)가 부르는 낱말(`no list` · `Revocation`)이 그 줄에 있다.
#[test]
fn plugin_verify_success_screen_follows_the_screen_language() {
    for (name, listed, ko_last, en_last) in [
        (
            "verify-no-list",
            false,
            "  폐기  목록 없음 — 폐기 여부를 확인하지 못했습니다",
            "  Revocation  no list — could not check whether this version is revoked",
        ),
        (
            "verify-listed",
            true,
            "  폐기  serial 1 — 이 판을 겨누는 항목 없음",
            "  Revocation  serial 1 — no entry targets this version",
        ),
    ] {
        let (d, dir, pk, state) = signed_plugin(name, listed);
        let args = [
            "plugin",
            "verify",
            "--dir",
            dir.to_str().expect("경로"),
            "--public-key",
            pk.to_str().expect("경로"),
            "--state-dir",
            state.to_str().expect("경로"),
        ];
        let (ko_code, ko, ko_err) = remedy("ko", &args);
        let (en_code, en, en_err) = remedy("en", &args);
        assert_eq!((ko_code, en_code), (0, 0), "{name}\n{ko_err}\n{en_err}");
        let head = dir.display().to_string();
        assert_eq!(
            trimmed(ko.lines()),
            [
                head.as_str(),
                "  서명  verify-demo 1.0.0 (2026-11-10T00:00:00Z)",
                "  파일  1 개 — 매니페스트와 전부 일치",
                ko_last,
            ],
            "{name}: 한국어 화면"
        );
        let en_lines = trimmed(en.lines());
        assert_eq!(
            en_lines,
            [
                head.as_str(),
                "  Signature   verify-demo 1.0.0 (2026-11-10T00:00:00Z)",
                "  Files       1 — all match the manifest",
                en_last,
            ],
            "{name}: 영어 화면"
        );
        // 값이 한 열에 선다 — 꼬리표 셋 뒤의 첫 글자 자리가 같다.
        let cols: Vec<usize> = en_lines[1..]
            .iter()
            .map(|l| {
                l.len()
                    - l[2..]
                        .trim_start_matches(char::is_alphabetic)
                        .trim_start()
                        .len()
            })
            .collect();
        assert!(
            cols.windows(2).all(|w| w[0] == w[1]),
            "{name}: 값의 열 {cols:?}"
        );
        assert_no_hangul(name, &en, &en_err, &d);
        if !listed {
            assert!(
                en_last.contains("Revocation  no list"),
                "끝줄 풀이가 부르는 낱말"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}

// ─────────────────────────────── 룰 서명 확인의 실패 · 허용 목록 · 폐기 목록 · collect · plan (2026-12-08 · L4)
//
// 한국어 줄은 바뀌기 전 글(바탕 원문 `trust_cmd.rs` · `main.rs` · `remedy-trust` 의 글을 옮겨 적은 기대)이다. 영어
// 화면(표준 출력 · 표준 오류)에는 제품이 지은 한글이 없다 — 작업 폴더 경로와 OS 오류 문구는 빼고 본다(입력과
// 로케일의 것이다). 두 언어의 종료 코드가 같고, 명령이 쓴 파일(상태 폴더 · 결과 파일)은 두 언어에서 같다.

/// OS 가 이 로케일로 내는 '파일 없음' 문구 — 실행 파일이 같은 기계에서 같은 문구를 되풀이한다(한국어 Windows 에서는
/// 한글이다).
fn os_not_found() -> String {
    std::fs::read("remedy-no-such-file-for-this-test")
        .unwrap_err()
        .to_string()
}

/// 한 언어의 (표준 출력, 표준 오류).
type Screen = (String, String);

/// 두 언어로 같은 명령 — (종료 코드, 한국어 화면, 영어 화면). 종료 코드는 두 언어에서 같다.
fn both(args: &[&str]) -> (i32, Screen, Screen) {
    let (ko_code, ko_out, ko_err) = remedy("ko", args);
    let (en_code, en_out, en_err) = remedy("en", args);
    assert_eq!(ko_code, en_code, "{args:?}: 종료 코드\n{ko_err}\n{en_err}");
    (ko_code, (ko_out, ko_err), (en_out, en_err))
}

/// 한 언어의 화면에 이 줄들이 이 차례로 이어 있다.
fn assert_lines_in(what: &str, text: &str, want: &[&str]) {
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        lines.windows(want.len()).any(|w| w == want),
        "{what}: 줄이 없다 — {want:#?}\n{text}"
    );
}

/// 실패한 명령의 두 언어 — 한국어 오류에 `ko` 줄들이, 영어 오류에 `en` 줄들이 있고 영어 화면에 한글이 없다(작업
/// 폴더 경로 · OS 문구 밖).
fn assert_failure(what: &str, d: &Path, args: &[&str], code: i32, ko: &[&str], en: &[&str]) {
    let (got, (_, ko_err), (en_out, en_err)) = both(args);
    assert_eq!(got, code, "{what}\n{ko_err}\n{en_err}");
    assert_lines_in(what, &ko_err, ko);
    assert_lines_in(what, &en_err, en);
    let os = os_not_found();
    assert_no_hangul(what, &en_out, &en_err.replace(&os, "<OS>"), d);
}

/// 시험의 키쌍과 그 공개키 파일.
fn keypair_in(d: &Path) -> (minisign::KeyPair, PathBuf) {
    let kp = minisign::KeyPair::generate_unencrypted_keypair().expect("키쌍");
    let pk = d.join("pub.key");
    std::fs::write(&pk, kp.pk.to_box().expect("공개키 상자").to_string()).expect("공개키");
    (kp, pk)
}

/// 목록 파일 — 서명 4줄 + 빈 줄 + 본문(`cargo xtask sign revocations` · `allowlist` 와 같은 꼴).
fn write_signed_list(kp: &minisign::KeyPair, body: &str, comment: &str, to: &Path) {
    let sig = minisign::sign(
        Some(&kp.pk),
        &kp.sk,
        body.as_bytes(),
        Some(comment),
        Some("remedy list"),
    )
    .expect("서명");
    let mut text = sig.to_string();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text.push('\n');
    text.push_str(body);
    std::fs::write(to, text).expect("목록 파일");
}

/// 서명한 룰 폴더(`plugin.yaml` 하나)를 이 키로 — [`signed_plugin`] 과 같은 꼴.
fn sign_rule_folder(kp: &minisign::KeyPair, dir: &Path) {
    std::fs::create_dir_all(dir).expect("룰 폴더");
    std::fs::write(dir.join("plugin.yaml"), "id: verify-demo\n").expect("plugin.yaml");
    let manifest = remedy_trust::Manifest::render(&remedy_trust::collect(dir).expect("트리"));
    let comment =
        remedy_trust::TrustedComment::render("verify-demo", "1.0.0", "2026-12-08T00:00:00Z");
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

fn s(p: &Path) -> &str {
    p.to_str().expect("경로")
}

/// **룰 서명 확인의 실패 갈래**가 화면 언어를 따른다 — 키 파일을 읽지 못함 · 서명 파일이 없음 · 서명 뒤 바뀐 파일 ·
/// 서명 목록 밖의 파일 · 빠진 파일, 그리고 신뢰 앵커가 박히지 않은 빌드(개발 빌드).
#[test]
fn plugin_verify_failures_follow_the_screen_language() {
    let d = work("verify-failures");
    let (kp, pk) = keypair_in(&d);
    let os = os_not_found();

    let no_key = d.join("no.key");
    let dir = d.join("rule");
    sign_rule_folder(&kp, &dir);
    assert_failure(
        "키 파일",
        &d,
        &[
            "plugin",
            "verify",
            "--dir",
            s(&dir),
            "--public-key",
            s(&no_key),
        ],
        4,
        &[&format!(
            "실패: {} 를 읽지 못했습니다: {os}",
            no_key.display()
        )],
        &[&format!("Error: could not read {}: {os}", no_key.display())],
    );

    let unsigned = d.join("unsigned");
    std::fs::create_dir_all(&unsigned).expect("폴더");
    std::fs::write(unsigned.join("plugin.yaml"), "id: verify-demo\n").expect("plugin.yaml");
    let manifest = unsigned.join(remedy_trust::MANIFEST_NAME);
    assert_failure(
        "서명 없음",
        &d,
        &[
            "plugin",
            "verify",
            "--dir",
            s(&unsigned),
            "--public-key",
            s(&pk),
        ],
        5,
        &[&format!(
            "실패: {} 를 읽지 못했습니다 — 서명되지 않은 플러그인일 수 있습니다 ({os})",
            manifest.display()
        )],
        &[&format!(
            "Error: could not read {} — the rule folder may not be signed ({os})",
            manifest.display()
        )],
    );

    // 바뀐 파일과 목록 밖의 파일 — 한 화면에 함께(목록의 차례 뒤에 목록 밖).
    let changed = d.join("changed");
    sign_rule_folder(&kp, &changed);
    std::fs::write(changed.join("plugin.yaml"), "id: verify-demo\n# changed\n").expect("고침");
    std::fs::write(changed.join("extra.yar"), "rule x { condition: true }\n").expect("더함");
    assert_failure(
        "바뀐 파일",
        &d,
        &[
            "plugin",
            "verify",
            "--dir",
            s(&changed),
            "--public-key",
            s(&pk),
        ],
        5,
        &[
            "실패: 서명과 실제 파일이 다릅니다 (2건)",
            "  - plugin.yaml: 서명 이후 내용이 바뀌었습니다",
            "  - extra.yar: 서명되지 않은 파일이 들어 있습니다",
        ],
        &[
            "Error: the signature and the actual files differ (2)",
            "  - plugin.yaml: the content changed after signing",
            "  - extra.yar: an unsigned file is present",
        ],
    );

    let missing = d.join("missing");
    sign_rule_folder(&kp, &missing);
    std::fs::remove_file(missing.join("plugin.yaml")).expect("지움");
    assert_failure(
        "빠진 파일",
        &d,
        &[
            "plugin",
            "verify",
            "--dir",
            s(&missing),
            "--public-key",
            s(&pk),
        ],
        5,
        &[
            "실패: 서명과 실제 파일이 다릅니다 (1건)",
            "  - plugin.yaml: 서명된 파일이 없습니다",
        ],
        &[
            "Error: the signature and the actual files differ (1)",
            "  - plugin.yaml: the signed file is missing",
        ],
    );

    // 신뢰 앵커가 박힌 빌드(`REMEDY_TRUST_ANCHOR` 를 주고 지은 것)는 이 갈래가 없다.
    if option_env!("REMEDY_TRUST_ANCHOR").is_none() {
        assert_failure(
            "앵커 없음",
            &d,
            &["plugin", "verify", "--dir", s(&dir)],
            4,
            &["실패: 이 빌드에는 신뢰 앵커가 박혀 있지 않습니다. --public-key 로 공개키를 지정하거나, \
               REMEDY_TRUST_ANCHOR 를 주고 다시 빌드하십시오"],
            &[
                "Error: This build has no built-in trust anchor.",
                "  Give the public key with --public-key, or rebuild with REMEDY_TRUST_ANCHOR set",
            ],
        );
    }
    let _ = std::fs::remove_dir_all(&d);
}

const H1: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const H2: &str = "5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef";
const ISSUED: &str = "2026-12-08T00:00:00Z";

/// 허용 목록(serial 3 · 두 항목)과 빈 허용 목록(serial 4)의 파일.
fn allowlists(kp: &minisign::KeyPair, d: &Path) -> (PathBuf, PathBuf) {
    let entry = |h: &str, why: &str| remedy_trust::allowlist::Entry {
        sha256: h.into(),
        reason: why.into(),
    };
    let full = d.join("allow.sig");
    let body = remedy_trust::allowlist::render_body(&[entry(H1, "lab a"), entry(H2, "lab b")])
        .expect("본문");
    write_signed_list(
        kp,
        &body,
        &remedy_trust::allowlist::render_comment(3, ISSUED),
        &full,
    );
    let empty = d.join("allow-empty.sig");
    let body = remedy_trust::allowlist::render_body(&[]).expect("본문");
    write_signed_list(
        kp,
        &body,
        &remedy_trust::allowlist::render_comment(4, ISSUED),
        &empty,
    );
    (full, empty)
}

/// 같은 목록을 언어마다 새 상태 폴더로 반입한다 — (한국어 (종료 코드, 출력, 오류), 영어 같은 것). 두 상태 폴더의 파일
/// (반입한 목록 · 역행 금지 상태)은 바이트로 같다.
fn import_both(
    d: &Path,
    kind: &str,
    file: &Path,
    pk: &Path,
) -> ((i32, String, String), (i32, String, String)) {
    let mut out = Vec::new();
    let mut written = Vec::new();
    for lang in ["ko", "en"] {
        let state = d.join(format!("state-{kind}-{lang}"));
        let _ = std::fs::remove_dir_all(&state);
        out.push(remedy(
            lang,
            &[
                kind,
                "import",
                "--file",
                s(file),
                "--state-dir",
                s(&state),
                "--public-key",
                s(pk),
            ],
        ));
        let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(&state)
            .expect("상태 폴더")
            .map(|e| {
                let p = e.expect("항목").path();
                let name = p.file_name().unwrap().to_string_lossy().into_owned();
                (name, std::fs::read(&p).expect("상태 파일"))
            })
            .collect();
        files.sort();
        written.push(files);
    }
    let names: Vec<&str> = written[0].iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names.len(), 2, "{kind} import 가 쓴 파일: {names:?}");
    assert!(
        written[0] == written[1],
        "{kind} import: 화면 언어에 따라 상태 파일이 달라졌다"
    );
    let en = out.pop().expect("영어");
    let ko = out.pop().expect("한국어");
    assert_eq!(ko.0, en.0, "{kind} import 종료 코드\n{}\n{}", ko.2, en.2);
    (ko, en)
}

/// **조직 허용 목록의 확인 · 반입 화면**이 화면 언어를 따른다 — 꼬리표 뒤의 값은 언어마다 한 열에 서고, 항목 줄
/// (해시 · 사유)은 목록의 글 그대로다. 반입이 쓰는 상태 파일은 두 언어에서 같다.
#[test]
fn allowlist_screens_follow_the_screen_language() {
    let d = work("allowlist-screens");
    let (kp, pk) = keypair_in(&d);
    let (full, empty) = allowlists(&kp, &d);
    let items = [
        format!("    {}… — lab a", &H1[..16]),
        format!("    {}… — lab b", &H2[..16]),
    ];

    let (code, (ko, _), (en, en_err)) = both(&[
        "allowlist",
        "verify",
        "--file",
        s(&full),
        "--public-key",
        s(&pk),
    ]);
    assert_eq!(code, 0, "{en_err}");
    let head = full.display().to_string();
    assert_eq!(
        trimmed(ko.lines()),
        [
            head.as_str(),
            "  serial  3",
            "  발행    2026-12-08T00:00:00Z",
            "  항목    2 건",
            items[0].as_str(),
            items[1].as_str(),
        ]
    );
    assert_eq!(
        trimmed(en.lines()),
        [
            head.as_str(),
            "  Serial   3",
            "  Issued   2026-12-08T00:00:00Z",
            "  Entries  2",
            items[0].as_str(),
            items[1].as_str(),
        ]
    );
    assert_no_hangul("allowlist verify", &en, &en_err, &d);

    let (code, (ko, _), (en, en_err)) = both(&[
        "allowlist",
        "verify",
        "--file",
        s(&empty),
        "--public-key",
        s(&pk),
    ]);
    assert_eq!(code, 0, "{en_err}");
    assert_lines_in(
        "빈 허용 목록",
        &ko,
        &["  항목    없음 — 면제한 것이 없다고 서명해 말하는 목록입니다"],
    );
    assert_lines_in(
        "빈 허용 목록",
        &en,
        &["  Entries  none — the list is signed to say nothing is exempted"],
    );
    assert_no_hangul("빈 허용 목록", &en, &en_err, &d);

    let ((code, ko, _), (_, en, en_err)) = import_both(&d, "allowlist", &full, &pk);
    assert_eq!(code, 0, "{en_err}");
    let dest = |lang: &str| {
        d.join(format!("state-allowlist-{lang}"))
            .join(remedy_trust::allowlist::LIST_FILE)
            .display()
            .to_string()
    };
    assert_eq!(
        trimmed(ko.lines()),
        [
            format!("반입했습니다: {}", dest("ko")).as_str(),
            "  serial  3 (발행 2026-12-08T00:00:00Z)",
            "  항목    2 건",
            "",
            "  주의: 여기 있는 해시는 판정이 서도 삭제하지 않습니다 (조직 허용 목록).",
            "     판정과 사유는 그대로 보고됩니다 — 조용히 사라지지 않습니다.",
        ]
    );
    let en_lines = trimmed(en.lines());
    assert_eq!(
        en_lines,
        [
            format!("Imported: {}", dest("en")).as_str(),
            "  Serial   3 (issued 2026-12-08T00:00:00Z)",
            "  Entries  2",
            "",
            "  Note: hashes listed here are not deleted even when detected (org allowlist).",
            "        The verdict and reason are still reported — nothing disappears silently.",
        ]
    );
    assert!(
        en_lines[4..].iter().all(|l| l.chars().count() <= 80),
        "80칸"
    );
    assert_no_hangul("allowlist import", &en, &en_err, &d);
    let _ = std::fs::remove_dir_all(&d);
}

/// **폐기 목록의 확인 · 반입 화면**이 화면 언어를 따른다 — 범위(`below` 는 '미만' · below)까지. 반입이 쓰는 상태
/// 파일은 두 언어에서 같다.
#[test]
fn revocation_screens_follow_the_screen_language() {
    let d = work("revocation-screens");
    let (kp, pk) = keypair_in(&d);
    let entry = |plugin: &str, below: Option<&str>, exact: Option<&str>, why: &str| {
        remedy_trust::revocation::Entry {
            plugin: plugin.into(),
            below: below.map(String::from),
            exact: exact.map(String::from),
            reason: why.into(),
        }
    };
    let full = d.join("rev.sig");
    let body = remedy_trust::revocation::render_body(&[
        entry("rule-a", Some("1.2.0"), None, "lab a"),
        entry("rule-b", None, Some("2.0.0"), "lab b"),
    ])
    .expect("본문");
    write_signed_list(
        &kp,
        &body,
        &remedy_trust::revocation::render_comment(7, ISSUED),
        &full,
    );

    let (code, (ko, _), (en, en_err)) = both(&[
        "revocation",
        "verify",
        "--file",
        s(&full),
        "--public-key",
        s(&pk),
    ]);
    assert_eq!(code, 0, "{en_err}");
    let head = full.display().to_string();
    assert_eq!(
        trimmed(ko.lines()),
        [
            head.as_str(),
            "  serial  7",
            "  발행    2026-12-08T00:00:00Z",
            "  항목    2 건",
            "    rule-a 1.2.0 미만 — lab a",
            "    rule-b 2.0.0 — lab b",
        ]
    );
    assert_eq!(
        trimmed(en.lines()),
        [
            head.as_str(),
            "  Serial   7",
            "  Issued   2026-12-08T00:00:00Z",
            "  Entries  2",
            "    rule-a below 1.2.0 — lab a",
            "    rule-b 2.0.0 — lab b",
        ]
    );
    assert_no_hangul("revocation verify", &en, &en_err, &d);

    let empty = d.join("rev-empty.sig");
    let body = remedy_trust::revocation::render_body(&[]).expect("본문");
    write_signed_list(
        &kp,
        &body,
        &remedy_trust::revocation::render_comment(8, ISSUED),
        &empty,
    );
    let (code, (ko, _), (en, en_err)) = both(&[
        "revocation",
        "verify",
        "--file",
        s(&empty),
        "--public-key",
        s(&pk),
    ]);
    assert_eq!(code, 0, "{en_err}");
    assert_lines_in(
        "빈 폐기 목록",
        &ko,
        &["  항목    없음 — 폐기된 것이 없다고 서명해 말하는 목록입니다"],
    );
    assert_lines_in(
        "빈 폐기 목록",
        &en,
        &["  Entries  none — the list is signed to say nothing is revoked"],
    );
    assert_no_hangul("빈 폐기 목록", &en, &en_err, &d);

    let ((code, ko, _), (_, en, en_err)) = import_both(&d, "revocation", &full, &pk);
    assert_eq!(code, 0, "{en_err}");
    let dest = |lang: &str| {
        d.join(format!("state-revocation-{lang}"))
            .join(remedy_trust::revocation::LIST_FILE)
            .display()
            .to_string()
    };
    assert_eq!(
        trimmed(ko.lines()),
        [
            format!("반입했습니다: {}", dest("ko")).as_str(),
            "  serial  7 (발행 2026-12-08T00:00:00Z)",
            "  항목    2 건",
        ]
    );
    assert_eq!(
        trimmed(en.lines()),
        [
            format!("Imported: {}", dest("en")).as_str(),
            "  Serial   7 (issued 2026-12-08T00:00:00Z)",
            "  Entries  2",
        ]
    );
    assert_no_hangul("revocation import", &en, &en_err, &d);
    let _ = std::fs::remove_dir_all(&d);
}

/// **목록 명령의 실패 갈래**가 화면 언어를 따른다 — `--file` 이 없음(verify · import) · 공개키 파일을 읽지 못함 ·
/// 목록 파일을 읽지 못함 · 목록의 서명 주석이 형식 밖(`remedy-trust` 의 사유) · 상태 파일이 깨짐(역행 금지를 판정할 수
/// 없음), 그리고 앵커 없는 빌드. 같은 파일(`trust_cmd.rs`)의 `support-bundle` 이 `--run` 없이 불린 갈래도 본다.
#[test]
fn list_command_failures_follow_the_screen_language() {
    let d = work("list-failures");
    let (kp, pk) = keypair_in(&d);
    let os = os_not_found();

    for kind in ["allowlist", "revocation"] {
        for verb in ["verify", "import"] {
            assert_failure(
                &format!("{kind} {verb}: --file 없음"),
                &d,
                &[kind, verb, "--public-key", s(&pk)],
                4,
                &["실패: --file <목록> 옵션이 필요합니다"],
                &["Error: --file <list> is required"],
            );
        }
        let none = d.join("none.sig");
        // 공개키 파일을 읽지 못함 — 목록 파일보다 먼저 읽는다.
        let no_pk = d.join("none.pub");
        assert_failure(
            &format!("{kind} verify: 공개키 파일 없음"),
            &d,
            &[
                kind,
                "verify",
                "--file",
                s(&none),
                "--public-key",
                s(&no_pk),
            ],
            4,
            &[&format!(
                "실패: {} 를 읽지 못했습니다: {os}",
                no_pk.display()
            )],
            &[&format!("Error: could not read {}: {os}", no_pk.display())],
        );
        let state = d.join("state-none");
        assert_failure(
            &format!("{kind} import: 목록 파일 없음"),
            &d,
            &[
                kind,
                "import",
                "--file",
                s(&none),
                "--state-dir",
                s(&state),
                "--public-key",
                s(&pk),
            ],
            4,
            &[&format!(
                "실패: {} 를 읽지 못했습니다: {os}",
                none.display()
            )],
            &[&format!("Error: could not read {}: {os}", none.display())],
        );
        if option_env!("REMEDY_TRUST_ANCHOR").is_none() {
            assert_failure(
                &format!("{kind} verify: 앵커 없음"),
                &d,
                &[kind, "verify", "--file", s(&none)],
                4,
                &["실패: 이 빌드에는 신뢰 앵커가 박혀 있지 않습니다. --public-key 로 공개키를 지정하거나, \
                   REMEDY_TRUST_ANCHOR 를 주고 다시 빌드하십시오"],
                &[
                    "Error: This build has no built-in trust anchor.",
                    "  Give the public key with --public-key, or rebuild with REMEDY_TRUST_ANCHOR set",
                ],
            );
        }
    }

    // 서명은 맞지만 주석에 issued 가 없다 — `remedy-trust` 가 지은 사유가 머리 뒤에 실린다.
    let no_issued = d.join("no-issued.sig");
    let body = remedy_trust::revocation::render_body(&[]).expect("본문");
    write_signed_list(&kp, &body, "remedy-revocations serial=1", &no_issued);
    assert_failure(
        "주석 형식",
        &d,
        &["revocation", "verify", "--file", s(&no_issued), "--public-key", s(&pk)],
        5,
        &["실패: 폐기 목록을 읽지 못했습니다: serial 과 issued 가 둘 다 있어야 한다: \"serial=1\""],
        &["Error: the revocation list could not be read: both serial and issued are required: \
           \"serial=1\""],
    );

    // 상태 파일이 깨졌다 — 역행 금지를 판정할 수 없어 멈춘다(5).
    let (full, _) = allowlists(&kp, &d);
    let state = d.join("broken-state");
    std::fs::create_dir_all(&state).expect("상태 폴더");
    let trust_state = state.join(remedy_trust::revocation::STATE_FILE);
    std::fs::write(&trust_state, "{").expect("깨진 상태");
    let why = serde_json::from_str::<remedy_trust::TrustState>("{").unwrap_err();
    assert_failure(
        "깨진 상태",
        &d,
        &[
            "allowlist",
            "import",
            "--file",
            s(&full),
            "--state-dir",
            s(&state),
            "--public-key",
            s(&pk),
        ],
        5,
        &[&format!(
            "실패: {} 를 읽지 못했습니다: {why} — 역행 금지를 판정할 수 없으므로 멈춥니다. \
             상태가 손상됐다면 파일을 지우고 목록을 다시 반입하십시오",
            trust_state.display()
        )],
        &[&format!(
            "Error: could not read {}: {why} — rollback protection cannot be checked, so this \
             stops. If the state is damaged, delete the file and import the list again",
            trust_state.display()
        )],
    );
    assert_eq!(
        std::fs::read_to_string(&trust_state).expect("상태"),
        "{",
        "멈춘 반입이 상태를 고쳤다"
    );

    // 같은 파일의 support-bundle — `--run` 이 없다.
    assert_failure(
        "support-bundle --run 없음",
        &d,
        &["support-bundle"],
        4,
        &["실패: --run <run_id> 옵션이 필요합니다. 실행 id 는 apply 출력과 저널 이름에 있습니다"],
        &["Error: --run <run_id> is required (see the apply output or the journal name)"],
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// 결과 파일의 JSON 에서 실행마다 다른 칸(실행 id · 만든 시각 · artifacts.json 의 수집 시각)을 지운 것 — 두 언어의
/// 실행을 견줄 때 쓴다.
fn without_run_fields(bytes: &[u8]) -> serde_json::Value {
    let mut v: serde_json::Value = serde_json::from_slice(bytes).expect("결과 JSON");
    let o = v.as_object_mut().expect("봉투");
    let created = o.remove("created").expect("봉투의 created");
    assert!(o.remove("run_id").is_some(), "봉투의 run_id");
    // artifacts.json 은 본문에 수집 시각(초 단위)을 한 번 더 담는다 — 만든 시각과 같은 값이다. 두 언어의 실행이 초
    // 경계를 넘으면 갈리므로 함께 뺀다.
    if let Some(at) = o.remove("collected_at") {
        assert_eq!(at, created, "collected_at 은 created 와 같다");
    }
    v
}

/// **collect · plan 의 완료 줄과 plan 의 `--plugin` 없음 주의**가 화면 언어를 따르고, 결과 파일은 두 언어에서 같다
/// (실행마다 다른 실행 id · 시각만 빼고). `--plugin` 도 `--root` 도 없는 collect 의 거절도 본다. 룰의 remediate 가 Action
/// 하나를 지어(계획만 짓고 치료하지 않는다) 완료 줄의 Action 수가 룰이 있을 때와 없을 때 갈린다.
#[test]
fn collect_and_plan_lines_follow_the_screen_language() {
    let d = work("collect-plan");
    let tree = d.join("tree");
    std::fs::create_dir_all(&tree).expect("트리");
    std::fs::write(tree.join("a.js"), "var x = 1;\n").expect("a.js");
    let rule = d.join("plugin.yaml");
    std::fs::write(
        &rule,
        format!(
            "schema_version: 1
id: collect-plan
version: 1.0.0
min_core: '1.0.0'
platforms: [windows, linux]
name: {{ ko: '완료 줄 시험', en: 'done line probe' }}
scan_roots: ['{root}']
subjects: [file]
detect:
  - id: hit
    subject: file
    where:
      - {{ field: path, op: ends_with, value: 'a.js' }}
verdict:
  require: 'hit'
remediate:
  remove:
    - {{ ref: hit }}
",
            root = tree.display().to_string().replace('\\', "/")
        ),
    )
    .expect("plugin.yaml");

    let mut artifacts = Vec::new();
    let mut lines = Vec::new();
    let mut codes = Vec::new();
    for lang in ["ko", "en"] {
        let out = d.join(format!("artifacts-{lang}.json"));
        let (code, stdout, stderr) =
            remedy(lang, &["collect", "--plugin", s(&rule), "--out", s(&out)]);
        assert!(
            out.is_file(),
            "collect {lang}: 결과가 없다 — 종료 {code}\n{stderr}"
        );
        codes.push(code);
        let line = stdout
            .lines()
            .find(|l| l.contains(" -> "))
            .unwrap_or_else(|| panic!("완료 줄이 없다\n{stdout}"))
            .to_string();
        if lang == "en" {
            assert_no_hangul("collect", &stdout, &stderr, &d);
        }
        lines.push((out, line));
        artifacts.push(without_run_fields(
            &std::fs::read(&lines.last().unwrap().0).expect("결과"),
        ));
    }
    assert_eq!(codes[0], codes[1], "collect 종료 코드");
    assert!(
        artifacts[0] == artifacts[1],
        "화면 언어에 따라 artifacts.json 이 달라졌다"
    );
    // 보안 제품의 수는 기계의 것이다 — artifacts.json 에서 읽어 두 줄과 견준다. 잘림 꼬리(`  ** 상한 도달 - 잘림`)는
    // 걷기 상한(500,000 파일)을 넘는 트리가 있어야 나와 이 시험이 닿지 않는다.
    let products = artifacts[0]["security_products"]
        .as_array()
        .expect("artifacts.json 의 security_products 배열")
        .len();
    assert_eq!(
        lines[0].1,
        format!(
            "수집 완료 -> {}  파일 1 · 지속성 0 · 보안 제품 {products}",
            lines[0].0.display()
        )
    );
    assert_eq!(
        lines[1].1,
        format!(
            "Collected -> {}  files 1 · persistence 0 · security products {products}",
            lines[1].0.display()
        )
    );

    assert_failure(
        "collect 입력 없음",
        &d,
        &["collect", "--out", s(&d.join("none.json"))],
        4,
        &["실패: --plugin 또는 --root 중 하나는 있어야 합니다"],
        &["Error: either --plugin or --root is required"],
    );

    // 같은 스냅샷을 평가한 scan.json 으로 두 언어의 plan — 룰을 줄 때와 주지 않을 때.
    let scan = d.join("scan.json");
    let (code, _, stderr) = remedy(
        "ko",
        &[
            "evaluate",
            "--artifacts",
            s(&lines[0].0),
            "--plugin",
            s(&rule),
            "--out",
            s(&scan),
        ],
    );
    assert!(
        scan.is_file(),
        "evaluate: scan.json 이 없다 — 종료 {code}\n{stderr}"
    );
    for (with_rule, groups, want_actions) in [(true, 1, 1), (false, 1, 0)] {
        let mut plans = Vec::new();
        let mut screens = Vec::new();
        for lang in ["ko", "en"] {
            let out = d.join(format!("plan-{with_rule}-{lang}.json"));
            let state = d.join(format!("plan-state-{lang}"));
            let mut args = vec![
                "plan",
                "--scan",
                s(&scan),
                "--out",
                s(&out),
                "--state-dir",
                s(&state),
            ];
            if with_rule {
                args.extend(["--plugin", s(&rule)]);
            }
            let (code, stdout, stderr) = remedy(lang, &args);
            screens.push((code, stdout, stderr, out.display().to_string()));
            plans.push(std::fs::read(&out).expect("plan.json"));
        }
        let (en_code, en_out, en_err, en_path) = screens.pop().expect("영어");
        let (ko_code, ko_out, ko_err, ko_path) = screens.pop().expect("한국어");
        assert_eq!(ko_code, en_code, "plan 종료 코드\n{ko_err}\n{en_err}");
        assert!(
            without_run_fields(&plans[0]) == without_run_fields(&plans[1]),
            "화면 언어에 따라 plan.json 이 달라졌다"
        );
        let what = if with_rule {
            "plan"
        } else {
            "plan --plugin 없음"
        };
        // 봉투는 본문을 펼쳐 담는다(`#[serde(flatten)]`) — actions · verdicts 는 맨 위 칸이다.
        let plan = without_run_fields(&plans[0]);
        let count = |k: &str| {
            plan[k]
                .as_array()
                .unwrap_or_else(|| panic!("plan.json 의 {k} 배열"))
                .len()
        };
        let actions = count("actions");
        assert_eq!(count("verdicts"), groups, "{what}: 판정 그룹 수");
        assert_eq!(actions, want_actions, "{what}: Action 수");
        assert_lines_in(
            what,
            &ko_out,
            &[&format!(
                "계획 완료 -> {ko_path}  판정 그룹 {groups} · Action {actions}"
            )],
        );
        assert_lines_in(
            what,
            &en_out,
            &[&format!(
                "Planned -> {en_path}  verdict groups {groups} · Action {actions}"
            )],
        );
        let note_ko =
            "  주의 --plugin 이 없습니다. remediate 를 읽을 수 없어 Action 을 도출하지 않습니다";
        let note_en = "  Note no --plugin: remediate cannot be read, so no Action is derived";
        assert_eq!(
            ko_err.lines().any(|l| l == note_ko),
            !with_rule,
            "{what}\n{ko_err}"
        );
        assert_eq!(
            en_err.lines().any(|l| l == note_en),
            !with_rule,
            "{what}\n{en_err}"
        );
        assert_no_hangul(what, &en_out, &en_err, &d);
    }
    let _ = std::fs::remove_dir_all(&d);
}
