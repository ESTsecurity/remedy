//! 이 크레이트의 사유와 `remedy-cli` 의 `trust_cmd.rs`(`plugin verify` · `revocation` · `allowlist` 화면)의 두 말
//! (2026-12-08 · 목표 remedy_언어통일_콘솔안내 L4).
//!
//! 갈래마다 **한국어는 바뀌기 전 글**(바탕 원문의 글 — 새 구현에서 짓지 않고 옮겨 적은 기대)이고 **영어에는 한글이
//! 없다**. 이 시험 프로세스는 언어를 정하지 않으므로 `Display` 는 영어다 — 영어 `Display` 에 그 영어가 실리고 한글이
//! 없는지도 본다. 화면 전체(실행 파일 · 두 언어)는 `remedy-cli` 의 `tests/plugin_lint_screen.rs` 가 잰다.
//!
//! 끝의 [`korean_only_texts`] 는 원문을 낱말로 읽어 두 말 자리 밖의 한글 리터럴이 없음을 본다.

use super::*;
use std::path::PathBuf;

fn has_hangul(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(c,
            '\u{1100}'..='\u{11FF}' | '\u{3130}'..='\u{318F}' | '\u{A960}'..='\u{A97F}'
            | '\u{AC00}'..='\u{D7A3}' | '\u{D7B0}'..='\u{D7FF}')
    })
}

/// 한국어 = 기대 글 · 영어 = 기대 글 · 영어에 한글 없음.
fn assert_text(t: &Text, ko: &str, en: &str) {
    assert_eq!(t.ko(), ko);
    assert_eq!(t.en(), en);
    assert!(!has_hangul(t.en()), "영어에 한글: {}", t.en());
}

/// 사유를 든 갈래의 두 말.
fn reason(e: &TrustError) -> &Text {
    match e {
        TrustError::Comment(m) | TrustError::Manifest(m) | TrustError::Revocation(m) => m,
        other => panic!("사유를 든 갈래가 아니다: {other:?}"),
    }
}

/// 사유의 두 말이 기대 글이고, 영어 `Display`(머리 + 사유)에 그 영어가 있고 한글이 없다.
fn assert_reason(e: &TrustError, ko: &str, en: &str) {
    assert_text(reason(e), ko, en);
    let shown = e.to_string();
    assert!(shown.ends_with(&format!(": {en}")), "{shown}");
    assert!(!has_hangul(&shown), "영어 화면에 한글: {shown}");
}

const A64: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn tree_diffs_speak_both_languages() {
    let cases = [
        (
            TreeDiff::Missing {
                path: "rules/a.yar".into(),
            },
            "rules/a.yar: 서명된 파일이 없습니다",
            "rules/a.yar: the signed file is missing",
        ),
        (
            TreeDiff::Modified {
                path: "rules/a.yar".into(),
                expected: "a".into(),
                actual: "b".into(),
            },
            "rules/a.yar: 서명 이후 내용이 바뀌었습니다",
            "rules/a.yar: the content changed after signing",
        ),
        (
            TreeDiff::Extra {
                path: "rules/x.yar".into(),
            },
            "rules/x.yar: 서명되지 않은 파일이 들어 있습니다",
            "rules/x.yar: an unsigned file is present",
        ),
    ];
    let mut all = Vec::new();
    for (d, ko, en) in cases {
        assert_text(&d.text(), ko, en);
        assert_eq!(d.to_string(), en, "Display 는 지금 언어(영어)다");
        all.push(d);
    }
    // 머리와 줄마다의 자리가 함께 영어다.
    let shown = TrustError::TreeMismatch(all).to_string();
    assert!(!has_hangul(&shown), "{shown}");
    assert!(
        shown.starts_with("the signature and the actual files differ (3)")
            && shown.contains("\n  - rules/x.yar: an unsigned file is present"),
        "{shown}"
    );
}

#[test]
fn tree_errors_speak_both_languages() {
    let p = PathBuf::from("rules/a.yar");
    let io = std::io::Error::new(std::io::ErrorKind::NotFound, "gone");
    let cases = [
        (
            TreeError::Io {
                path: p.clone(),
                source: io,
            },
            "rules/a.yar 를 읽지 못했습니다: gone",
            "could not read rules/a.yar: gone",
        ),
        (
            TreeError::Symlink(p.clone()),
            "rules/a.yar 는 심볼릭 링크입니다 — 플러그인 트리에 담을 수 없습니다",
            "rules/a.yar is a symbolic link — a rule folder cannot contain one",
        ),
        (
            TreeError::NonUtf8(p),
            "rules/a.yar 의 이름이 UTF-8 이 아닙니다",
            "the name of rules/a.yar is not UTF-8",
        ),
    ];
    for (e, ko, en) in cases {
        assert_text(&e.text(), ko, en);
        assert_eq!(e.to_string(), en);
        // 폴더를 걷다 난 오류는 그대로 실린다.
        assert_eq!(OpenError::Walk(e).to_string(), en);
    }
}

#[test]
fn signature_comment_reasons_speak_both_languages() {
    let id_missing = "remedy-plugin version=1.0.0 signed=s";
    let signed_missing = "remedy-plugin id=x version=1.0.0";
    let cases = [
        (
            "timestamp:1",
            "remedy 서명이 아니다: \"timestamp:1\"".to_string(),
            "not a remedy signature: \"timestamp:1\"".to_string(),
        ),
        (
            "remedy-plugin id",
            "키=값 이 아닌 토큰이 있다: \"id\"".into(),
            "a token is not key=value: \"id\"".into(),
        ),
        (
            "remedy-plugin id=x who=y",
            "모르는 키: \"who\"".into(),
            "unknown key: \"who\"".into(),
        ),
        (
            id_missing,
            format!("id 이(가) 없다: {id_missing:?}"),
            format!("id is missing: {id_missing:?}"),
        ),
        (
            signed_missing,
            format!("signed 이(가) 없다: {signed_missing:?}"),
            format!("signed is missing: {signed_missing:?}"),
        ),
    ];
    for (raw, ko, en) in cases {
        let e = TrustedComment::parse(raw).expect_err(raw);
        assert!(matches!(e, TrustError::Comment(_)), "{e:?}");
        assert_reason(&e, &ko, &en);
    }
}

#[test]
fn manifest_reasons_speak_both_languages() {
    let not_utf8 = vec![0xffu8];
    let utf8 = std::str::from_utf8(&not_utf8).unwrap_err();
    let header = crate::manifest::HEADER;
    let line = |rest: &str| format!("{header}\n{rest}\n");
    let path = |p: &str| line(&format!("{A64}  {p}"));
    let cases: Vec<(Vec<u8>, String, String)> = vec![
        (
            vec![0xff],
            format!("UTF-8 이 아닙니다: {utf8}"),
            format!("not UTF-8: {utf8}"),
        ),
        (
            b"# other\n".to_vec(),
            format!("첫 줄이 {header:?} 가 아니다: \"# other\""),
            format!("the first line is not {header:?}: \"# other\""),
        ),
        (Vec::new(), "비어 있습니다".into(), "it is empty".into()),
        (
            line("nope").into_bytes(),
            "2줄: '<sha256>  <경로>' 형식이 아닙니다".into(),
            "line 2: not of the form '<sha256>  <path>'".into(),
        ),
        (
            line("abc  plugin.yaml").into_bytes(),
            "2줄: sha256 이 64자리 hex 가 아닙니다".into(),
            "line 2: the sha256 is not 64 hex characters".into(),
        ),
        (
            path("").into_bytes(),
            "2줄: 경로가 비어 있습니다".into(),
            "line 2: the path is empty".into(),
        ),
        (
            path("rules\\a.yar").into_bytes(),
            format!("2줄: 경로 구분자는 '/' 다 — {:?}", "rules\\a.yar"),
            format!(
                "line 2: the path separator must be '/' — {:?}",
                "rules\\a.yar"
            ),
        ),
        (
            path("/etc/x").into_bytes(),
            "2줄: 절대경로는 담을 수 없다 — \"/etc/x\"".into(),
            "line 2: an absolute path is not allowed — \"/etc/x\"".into(),
        ),
        (
            path("C:/x").into_bytes(),
            "2줄: 드라이브 지정은 담을 수 없다 — \"C:/x\"".into(),
            "line 2: a drive letter is not allowed — \"C:/x\"".into(),
        ),
        (
            path("./a").into_bytes(),
            "2줄: '.' · '..' · 빈 조각을 담을 수 없다 — \"./a\"".into(),
            "line 2: '.', '..' and empty segments are not allowed — \"./a\"".into(),
        ),
        (
            format!("{header}\n{A64}  plugin.yaml\n{A64}  plugin.yaml\n").into_bytes(),
            "3줄: 같은 경로가 두 번 나온다 — \"plugin.yaml\"".into(),
            "line 3: the same path appears twice — \"plugin.yaml\"".into(),
        ),
        (
            format!("{header}\n").into_bytes(),
            "파일이 한 개도 없습니다".into(),
            "no files are listed".into(),
        ),
    ];
    for (bytes, ko, en) in cases {
        let e = Manifest::parse(&bytes).expect_err(&ko);
        assert!(matches!(e, TrustError::Manifest(_)), "{e:?}");
        assert_reason(&e, &ko, &en);
    }
}

fn entry(below: Option<&str>, exact: Option<&str>, why: &str) -> revocation::Entry {
    revocation::Entry {
        plugin: "x".into(),
        below: below.map(String::from),
        exact: exact.map(String::from),
        reason: why.into(),
    }
}

#[test]
fn revocation_entry_reasons_speak_both_languages() {
    let cases = [
        (
            entry(Some("1.0"), None, "r"),
            "'x' 의 below 가 x.y.z 가 아니다: \"1.0\"",
            "'x' has a below that is not x.y.z: \"1.0\"",
        ),
        (
            entry(None, Some("1.0"), "r"),
            "'x' 의 exact 가 x.y.z 가 아니다: \"1.0\"",
            "'x' has an exact that is not x.y.z: \"1.0\"",
        ),
        (
            entry(Some("1.0.0"), Some("1.0.0"), "r"),
            "'x' 에 below 와 exact 가 둘 다 있습니다 — 어느 쪽을 겨누는지 알 수 없습니다",
            "'x' has both below and exact — it is unclear which one it targets",
        ),
        (
            entry(None, None, "r"),
            "'x' 에 below 도 exact 도 없습니다 — 무엇을 폐기하는지 말하지 않습니다",
            "'x' has neither below nor exact — it does not say what is revoked",
        ),
        (
            entry(Some("1.0.0"), None, "  "),
            "'x' 에 사유가 없습니다",
            "'x' has no reason",
        ),
    ];
    for (e, ko, en) in cases {
        let err = revocation::render_body(std::slice::from_ref(&e)).expect_err(ko);
        assert_reason(&err, ko, en);
    }
}

/// 본문에 서명한 목록 파일 — 서명 4줄 + 빈 줄 + 본문(`cargo xtask sign revocations` 와 같은 꼴).
fn signed_list(body: &str, comment: &str) -> (Anchor, String) {
    let kp = minisign::KeyPair::generate_unencrypted_keypair().expect("키쌍");
    let sig = minisign::sign(
        Some(&kp.pk),
        &kp.sk,
        body.as_bytes(),
        Some(comment),
        Some("remedy revocation list"),
    )
    .expect("서명");
    let mut text = sig.to_string();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text.push('\n');
    text.push_str(body);
    let pk = kp.pk.to_box().expect("공개키 상자").to_string();
    (Anchor::from_public_key_file(&pk).expect("앵커"), text)
}

#[test]
fn revocation_list_reasons_speak_both_languages() {
    const OK: &str = "remedy-revocations serial=1 issued=2026-12-08T00:00:00Z";
    let bad_json = serde_json::from_str::<revocation::Body>("{not json").unwrap_err();
    let cases = [
        (
            "{not json".to_string(),
            OK,
            format!("본문을 읽지 못했습니다: {bad_json}"),
            format!("the body could not be read: {bad_json}"),
        ),
        (
            r#"{"schema_version":2,"entries":[]}"#.into(),
            OK,
            "모르는 schema_version 2 (이 코어는 1)".into(),
            "unknown schema_version 2 (this core is 1)".into(),
        ),
        (
            r#"{"schema_version":1,"entries":[{"plugin":"x","below":"1.0.0","reason":" "}]}"#
                .into(),
            OK,
            "'x' 에 사유가 없습니다".into(),
            "'x' has no reason".into(),
        ),
        (
            r#"{"schema_version":1,"entries":[]}"#.into(),
            "remedy-plugin id=x",
            "폐기 목록 서명이 아니다 — 주석이 \"remedy-revocations \" 로 시작하지 않는다: \
             \"remedy-plugin id=x\""
                .into(),
            "not a revocation list signature — the comment does not start with \
             \"remedy-revocations \": \"remedy-plugin id=x\""
                .into(),
        ),
    ];
    for (body, comment, ko, en) in cases {
        let (anchor, text) = signed_list(&body, comment);
        let e = revocation::parse_signed(&anchor, &text).expect_err(&ko);
        assert_reason(&e, &ko, &en);
    }
}

#[test]
fn list_file_shape_reasons_speak_both_languages() {
    let cases = [
        (
            "a\nb\n",
            "서명 4줄이 없습니다 — 서명된 목록 파일이 아닙니다",
            "the 4 signature lines are missing — this is not a signed list file",
        ),
        (
            "a\nb\nc\nd\nbody",
            "서명 뒤에 빈 줄이 없습니다 — 본문이 시작되지 않습니다",
            "no blank line after the signature — the body does not start",
        ),
        (
            "a\nb\nc\nd\n\n  ",
            "본문이 비어 있습니다",
            "the body is empty",
        ),
    ];
    for (text, ko, en) in cases {
        let e = revocation::split(text).expect_err(ko);
        assert_reason(&e, ko, en);
    }
}

#[test]
fn serial_and_issued_reasons_speak_both_languages() {
    let cases = [
        (
            "serial",
            "키=값 이 아닌 토큰: \"serial\"",
            "a token that is not key=value: \"serial\"",
        ),
        (
            "serial=x",
            "serial 이 수가 아니다: \"x\"",
            "serial is not a number: \"x\"",
        ),
        ("who=1", "모르는 키: \"who\"", "unknown key: \"who\""),
        (
            "serial=1",
            "serial 과 issued 가 둘 다 있어야 한다: \"serial=1\"",
            "both serial and issued are required: \"serial=1\"",
        ),
    ];
    for (raw, ko, en) in cases {
        let e = revocation::parse_serial_issued(raw).expect_err(raw);
        assert_reason(&e, ko, en);
    }
}

#[test]
fn the_built_in_minimum_reason_speaks_both_languages() {
    let e = revocation::MinVersions::from_pairs(&[("x", "1.0")]).expect_err("1.0");
    assert_reason(
        &e,
        "내장 최소 버전 'x' = \"1.0\" 가 x.y.z 가 아니다",
        "the built-in minimum version 'x' = \"1.0\" is not x.y.z",
    );
}

#[test]
fn allowlist_reasons_keep_both_languages_in_order() {
    // 이미 두 말이던 사유 — 담는 칸만 바뀌었다(고른 글 → 두 말). 한국어가 첫째, 영어가 둘째다.
    let e = allowlist::render_body(&[allowlist::Entry {
        sha256: "deadbeef".into(),
        reason: "r".into(),
    }])
    .expect_err("deadbeef");
    assert_reason(
        &e,
        "'deadbeef' 은 SHA-256 이 아닙니다 — 16진 64자여야 합니다",
        "'deadbeef' is not a SHA-256 — it must be 64 hex characters",
    );
}

#[test]
fn freshness_messages_speak_both_languages() {
    let revocation::Policy::WarnAndProceed(warn) =
        revocation::freshness_policy(&revocation::Freshness::Absent, false)
    else {
        panic!("대화형은 경고하고 진행한다");
    };
    assert_text(
        &warn,
        "폐기 목록이 없습니다 — 폐기된 플러그인을 걸러 내지 못한 채로 진행합니다. \
         `revocation import` 로 목록을 반입하면 이 경고가 사라집니다",
        "There is no revocation list — this continues without filtering out revoked \
         rules. Import a list with `revocation import` to clear this warning",
    );
    let revocation::Policy::Stop(stop) =
        revocation::freshness_policy(&revocation::Freshness::Absent, true)
    else {
        panic!("무인은 멈춘다");
    };
    assert_text(
        &stop,
        "폐기 목록이 없어 무인 실행을 멈춥니다. 폐쇄망이라면 인터넷에 연결된 \
         기계에서 목록을 받아 `--revocations <파일>` 로 반입하십시오 (설계-03 §6). \
         사람이 보고 있지 않은 곳에서 폐기된 플러그인이 도는 것은 조용한 오작동입니다",
        "There is no revocation list, so the unattended run stops. On a closed network, \
         get the list on a machine with internet access and import it with \
         `--revocations <file>` (design-03 §6). A revoked rule running where no one \
         is watching is a silent malfunction",
    );
}

#[test]
fn ranges_speak_both_languages() {
    let v = Version::new(1, 2, 0);
    assert_text(
        &version::Range::Below(v).text(),
        "1.2.0 미만",
        "below 1.2.0",
    );
    assert_eq!(version::Range::Below(v).to_string(), "below 1.2.0");
    assert_text(&version::Range::Exact(v).text(), "1.2.0", "1.2.0");
}

// ─────────────────────────────────────────── 짝 없는 한국어가 없다

/// Rust 원문의 낱말 읽기 — `remedy-sdk` 의 lint 시험 · `remedy-detect` 의 정적 시험과 같은 파일.
#[path = "../../remedy-sdk/src/lint/rust_tokens.rs"]
mod rust_tokens;

/// **영어 짝 없는 한글 리터럴이 없다** — `remedy-detect` 의 `korean_only_texts` 를 이 크레이트와, 이 크레이트의 사유를
/// 화면에 내는 `remedy-cli` 의 `trust_cmd.rs` 에 맞춘 것이다.
///
/// 원문(시험 · 주석 밖)에서 한글이 든 문자열 리터럴(이스케이프를 푼 글)을 찾는다. 빼는 것은 두 말을 짓는 자리의
/// 한국어 인자뿐이다 — 함수 `Text::new(한국어, 영어)` · `i18n::t(…)` · 이 크레이트의 `bad(…)`(`allowlist.rs` 의
/// 함수와 `revocation.rs` 의 클로저 — 둘 다 두 말을 받는다)와, 메서드 `.t(…)` · `.pick(…)`(`Lang` 의 것). 영어 인자 안
/// 리터럴에 한글이 있으면 멈춘다. 영어 인자에 영어가 실제로 있는지는 위의 런타임 시험과 실행 파일 시험이 닿는
/// 갈래만 본다 — 상태 폴더 만들기 · 목록 옮기기 · 상태 쓰기의 입출력 실패, 파일 없음 밖의 읽기 실패(권한 · 잠금 등),
/// 상태 직렬화 실패, 해석이 먼저 걸러 닿지 않는 `(malformed)` 갈래는 이 정적 시험(영어 인자에 한글 없음)만 본다.
mod korean_only_texts {
    use super::has_hangul;
    use super::rust_tokens::{
        arg_ranges, call_sites, crate_sources, id, lex, p, without_tests, Tok,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

    /// 두 말을 짓는 함수의 경로 — 한국어가 첫째 인자, 영어가 둘째다.
    const FUNCTIONS: [&[&str]; 3] = [&["Text", "new"], &["t"], &["bad"]];
    /// 두 말에서 고르는 메서드(`Lang::t` · `Lang::pick`) — 한국어가 첫째, 영어가 둘째다.
    const METHODS: [&str; 2] = ["t", "pick"];

    /// `.이름(` 마다 여는 괄호의 자리.
    fn method_sites(t: &[Tok], name: &str) -> Vec<usize> {
        (0..t.len().saturating_sub(2))
            .filter(|&k| t[k] == p('.') && t[k + 1] == id(name) && t[k + 2] == p('('))
            .map(|k| k + 2)
            .collect()
    }

    /// 파일 하나에서 (짝 없는 한글 리터럴, 두 말 자리 수). 두 말 자리의 영어 인자 안 리터럴에 한글이 있으면 멈춘다.
    fn lone_korean(file: &str, t: &[Tok]) -> (Vec<String>, usize) {
        let mut opens: Vec<(String, usize)> = Vec::new();
        for path in FUNCTIONS {
            opens.extend(
                call_sites(t, path)
                    .into_iter()
                    .map(|o| (path.join("::"), o)),
            );
        }
        for m in METHODS {
            opens.extend(method_sites(t, m).into_iter().map(|o| (format!(".{m}"), o)));
        }
        let mut paired = BTreeSet::new();
        for (what, open) in &opens {
            let args = arg_ranges(t, *open);
            assert_eq!(args.len(), 2, "{file}: {what} 의 인자: {args:?}");
            if let Some(Tok::Str(s)) = t[args[1].clone()]
                .iter()
                .find(|x| matches!(x, Tok::Str(s) if has_hangul(s)))
            {
                panic!("{file}: 두 말의 영어 자리({what})에 한글 {s:?}");
            }
            paired.extend(args[0].clone());
        }
        let lone = t
            .iter()
            .enumerate()
            .filter_map(|(k, x)| match x {
                Tok::Str(s) if has_hangul(s) && !paired.contains(&k) => Some(s.clone()),
                _ => None,
            })
            .collect();
        (lone, opens.len())
    }

    #[test]
    fn no_korean_only_texts() {
        let here = Path::new(env!("CARGO_MANIFEST_DIR"));
        let (sources, test_mods) = crate_sources(&here.join("src"));
        assert!(
            test_mods.contains("two_language_tests")
                && !sources.contains_key("two_language_tests.rs"),
            "시험 모듈을 가르지 못했다: {test_mods:?}"
        );
        let mut files: BTreeMap<String, Vec<Tok>> = sources
            .into_iter()
            .map(|(f, t)| (format!("remedy-trust/{f}"), t))
            .collect();
        assert_eq!(files.len(), 6, "remedy-trust 의 원문: {:?}", files.keys());
        // 이 크레이트의 사유를 화면에 내는 명령들 — 파일 모듈로 선언한 시험이 없다(시험은 `src/tests.rs`). 안에 둔
        // 시험 항목이 생겨도 `without_tests` 가 그 자리를 뺀다.
        let cmd = here.join("../remedy-cli/src/trust_cmd.rs");
        let (toks, mods) =
            without_tests(lex(&std::fs::read_to_string(&cmd).expect("trust_cmd.rs")));
        assert!(mods.is_empty(), "{mods:?}");
        files.insert("remedy-cli/trust_cmd.rs".into(), toks);

        let mut lone = BTreeMap::new();
        let mut sites = BTreeMap::new();
        for (f, t) in &files {
            let (l, n) = lone_korean(f, t);
            sites.insert(f.clone(), n);
            if !l.is_empty() {
                lone.insert(f.clone(), l);
            }
        }
        // 두 말 자리를 이만큼은 찾는다 — 적게 찾으면 읽기가 무너진 것이다(판정이 공허하다).
        assert!(
            sites["remedy-cli/trust_cmd.rs"] >= 55 && sites.values().sum::<usize>() >= 110,
            "두 말 자리: {sites:?}"
        );
        assert!(
            lone.is_empty(),
            "영어 짝 없는 한글 리터럴 — 새 문구는 두 말로 짓는다: {lone:#?}"
        );
    }
}
