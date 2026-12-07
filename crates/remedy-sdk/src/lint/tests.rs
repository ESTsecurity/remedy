//! lint 의 시험 — 2026-11-17 에 그 파일에서 떼어 냈다. 내용은 그대로이고, 안에 든 모듈의 `super::` 만
//! `super::super::`(= 그 모듈)로 바꿨다.

mod schema_hint_tests {
    use super::super::schema_hints;

    fn manifest(where_: &str, exclude: &str) -> String {
        format!(
            r#"
schema_version: 1
id: t
version: 1.0.0
min_core: "1.0.0"
platforms: [linux]
kind: check
name: {{ ko: "t", en: "t" }}
scan_roots: ["/opt"]
subjects: [file]
detect:
  - id: r
    subject: file
    where:
{where_}
{exclude}
verdict: {{ require: "r" }}
"#
        )
    }

    #[test]
    fn an_unknown_operator_is_named_with_its_place_and_the_valid_ones() {
        // 1.10.0 에서 이 룰은 `untagged enum Condition at line 11 column 5` 로만 나왔다.
        let y = manifest(
            "      - { field: path, op: ends_with, value: '.jar' }\n      - { field: path, op: zip_contains, value: 'x' }",
            "",
        );
        assert!(serde_yaml_ng::from_str::<crate::manifest::PluginManifest>(&y).is_err());
        let h = schema_hints(&y);
        assert_eq!(h.len(), 1, "{h:?}");
        assert!(h[0].ko().contains("detect[0] ('r').where[1]"), "{h:?}");
        assert!(h[0].ko().contains("모르는 연산자 'zip_contains'"), "{h:?}");
        assert!(
            h[0].ko().contains("ends_with"),
            "쓸 수 있는 것을 말하지 않았다: {h:?}"
        );
        // 영어 화면도 같은 자리 · 같은 연산자 목록을 말한다.
        assert!(h[0].en().contains("detect[0] ('r').where[1]"), "{h:?}");
        assert!(
            h[0].en().contains("unknown operator 'zip_contains'"),
            "{h:?}"
        );
        assert!(h[0].en().contains("ends_with"), "{h:?}");
    }

    #[test]
    fn nested_groups_exclude_and_unknown_keys_are_reached() {
        let y = manifest(
            "      - any:\n          - { field: path, op: ends_with, valu: '.jar' }\n          - { yara: 'rules/a.yar:x', op: equals }",
            "    exclude:\n      - { field: path, op: inside }",
        );
        let hints = schema_hints(&y);
        let h = hints.iter().map(|t| t.ko()).collect::<Vec<_>>().join("\n");
        assert!(h.contains("where[0].any[0]: 모르는 칸 'valu'"), "{h}");
        assert!(
            h.contains("where[0].any[1]: yara 술어에 모르는 칸 'op'"),
            "{h}"
        );
        assert!(h.contains("exclude[0]: 모르는 연산자 'inside'"), "{h}");
        let en = hints.iter().map(|t| t.en()).collect::<Vec<_>>().join("\n");
        assert!(en.contains("where[0].any[0]: unknown key 'valu'"), "{en}");
        assert!(
            en.contains("where[0].any[1]: unknown key 'op' in a yara predicate"),
            "{en}"
        );
        assert!(en.contains("exclude[0]: unknown operator 'inside'"), "{en}");
    }

    /// **힌트의 갈래마다 영어 화면에 한글이 없다** — 아홉 갈래(조건 목록이 아님 · 술어가 아님 · yara 의 모르는 칸 ·
    /// 묶음의 다른 칸 · 모르는 칸 · field 없음 · op 없음 · 모르는 연산자 · 글자가 아닌 op)를 한 매니페스트로 밟아 갈래마다
    /// 그 힌트가 나옴을 단정하고, 영어 힌트에 한글이 없는지 본다. 힌트는 `lint()` 를 거치지 않으므로 그 영어 화면
    /// 감시가 보지 못한다 — 그래서 여기서 본다(입력에 한글이 없어 되풀이할 한글도 없다).
    #[test]
    fn every_hint_branch_is_english_on_the_english_screen() {
        let y = manifest(
            "      - all: 1\n      - just text\n      - { yara: 'rules/a.yar:x', op: equals }\n      \
             - { all: [], field: path }\n      - { field: path, op: ends_with, valu: '.jar' }\n      \
             - { op: ends_with, value: '.jar' }\n      - { field: path, value: '.jar' }\n      \
             - { field: path, op: zip_contains, value: '.jar' }\n      \
             - { field: path, op: [ends_with], value: '.jar' }",
            "",
        );
        let hints = schema_hints(&y);
        let ko: Vec<&str> = hints.iter().map(|h| h.ko()).collect();
        let at = "detect[0] ('r').where";
        let want = [
            format!("{at}[0].all: 조건의 목록이어야 한다"),
            format!("{at}[1]: 술어가 아니다"),
            format!("{at}[2]: yara 술어에 모르는 칸 'op'"),
            format!("{at}[3]: `all` · `any` 는 그 칸 하나만"),
            format!("{at}[4]: 모르는 칸 'valu'"),
            format!("{at}[5]: `field` 가 없다"),
            format!("{at}[6]: `op` 가 없다"),
            format!("{at}[7]: 모르는 연산자 'zip_contains'"),
            format!("{at}[8]: `op` 가 글자가 아니다"),
        ];
        assert_eq!(hints.len(), want.len(), "{ko:#?}");
        for (h, w) in ko.iter().zip(&want) {
            assert!(h.starts_with(w.as_str()), "{w} 가 아니다: {h}");
        }
        let hangul = |c: char| {
            matches!(c,
                '\u{1100}'..='\u{11FF}' | '\u{3130}'..='\u{318F}' | '\u{A960}'..='\u{A97F}'
                | '\u{AC00}'..='\u{D7A3}' | '\u{D7B0}'..='\u{D7FF}')
        };
        for h in &hints {
            assert!(
                !h.en().contains(hangul),
                "영어 힌트에 한글이 있다: {}",
                h.en()
            );
            assert!(
                h.en().starts_with(at),
                "영어 힌트가 자리를 말하지 않는다: {}",
                h.en()
            );
        }
    }

    #[test]
    fn a_manifest_that_parses_has_no_hints() {
        let y = manifest("      - { field: path, op: ends_with, value: '.jar' }", "");
        assert!(serde_yaml_ng::from_str::<crate::manifest::PluginManifest>(&y).is_ok());
        assert!(schema_hints(&y).is_empty());
    }
}

mod archive_field_tests {
    use super::super::{lint, Severity};
    use crate::manifest::PluginManifest;

    fn m(head: &str, subjects: &str, rule_subject: &str) -> PluginManifest {
        let y = format!(
            r#"
schema_version: 1
id: t
version: 1.0.0
min_core: "1.0.0"
platforms: [linux]
kind: check
name: {{ ko: "t", en: "t" }}
scan_roots: ["%FIXED_DISKS%"]
subjects: [{subjects}]
{head}
detect:
  - id: r
    subject: {rule_subject}
    where:
      - {{ field: path, op: ends_with, value: "pom.properties" }}
verdict: {{ require: "r" }}
"#
        );
        serde_yaml_ng::from_str(&y).unwrap_or_else(|e| panic!("{e}\n{y}"))
    }

    fn found(m: &PluginManifest) -> Vec<(Severity, String, String)> {
        lint(m)
            .into_iter()
            .map(|i| (i.severity, i.at, i.message.to_string()))
            .collect()
    }

    #[test]
    fn a_complete_archive_rule_has_no_archive_or_disk_issue() {
        let mm = m(
            "file_names: [\"*.jar\", \"*.war\"]\narchive_members: [\"pom.properties\", \"*.jar\"]",
            "file, archive_entry",
            "archive_entry",
        );
        let got = found(&mm);
        assert!(
            got.iter()
                .all(|(_, at, msg)| !at.starts_with("archive_members")
                    && !at.starts_with("file_names")
                    && at != "scan_roots[0]"
                    && !msg.contains("archive_entry")),
            "{got:#?}"
        );
    }

    #[test]
    fn archive_entry_without_file_or_members_is_an_error() {
        let no_file = m(
            "archive_members: [\"pom.properties\"]",
            "archive_entry",
            "archive_entry",
        );
        assert!(
            found(&no_file)
                .iter()
                .any(|(s, at, msg)| *s == Severity::Error
                    && at == "subjects"
                    && msg.contains("`file`")),
            "{:#?}",
            found(&no_file)
        );
        let no_members = m(
            "file_names: [\"*.jar\"]",
            "file, archive_entry",
            "archive_entry",
        );
        assert!(found(&no_members)
            .iter()
            .any(|(s, at, _)| *s == Severity::Error && at == "archive_members"));
        // 반대 방향은 경고다 — 칸이 아무 일도 하지 않을 뿐 수집이 틀리지는 않는다.
        let unused = m("archive_members: [\"pom.properties\"]", "file", "file");
        assert!(found(&unused)
            .iter()
            .any(|(s, at, _)| *s == Severity::Warning && at == "archive_members"));
    }

    #[test]
    fn a_path_in_a_name_pattern_is_an_error() {
        let mm = m(
            "file_names: [\"lib/*.jar\"]\narchive_members: ['META-INF\\MANIFEST.MF']",
            "file, archive_entry",
            "archive_entry",
        );
        let errs: Vec<String> = found(&mm)
            .into_iter()
            .filter(|(s, _, _)| *s == Severity::Error)
            .map(|(_, at, _)| at)
            .collect();
        assert!(
            errs.contains(&"file_names[0]".to_string())
                && errs.contains(&"archive_members[0]".to_string()),
            "{errs:?}"
        );
    }

    #[test]
    fn the_disk_token_warns_only_when_names_do_not_narrow_it() {
        // 디스크 토큰은 넓은 것이 뜻이라 깊이 경고를 내지 않는다 — 이름으로 좁히지 않았을 때만 말한다.
        let wide = m("", "file", "file");
        let w = found(&wide);
        assert!(
            w.iter().any(|(s, at, msg)| *s == Severity::Warning
                && at == "scan_roots[0]"
                && msg.contains("file_names")),
            "{w:#?}"
        );
        let narrow = m("file_names: [\"*.jar\"]", "file", "file");
        let n = found(&narrow);
        assert!(!n.iter().any(|(_, at, _)| at == "scan_roots[0]"), "{n:#?}");
    }

    #[test]
    fn the_disk_token_warns_for_a_path_subject_that_does_not_filter_by_name() {
        // `file` 은 `file_names` 로 좁혔어도 `dir` 의 수집기는 이름으로 거르지 않는다 — 그 subject 의 자리를 좁히라고 말한다.
        let mm = m("file_names: [\"*.jar\"]", "file, dir", "file");
        let got = found(&mm);
        assert!(
            got.iter().any(|(s, at, msg)| *s == Severity::Warning
                && at == "scan_roots[0]"
                && msg.contains("`dir` 는 디스크 전체를 걷는다")),
            "{got:#?}"
        );
    }
}

mod depth_tests {
    use super::super::root_depth;

    /// **구조가 같은 자리는 두 플랫폼에서 같은 깊이여야 한다.**
    ///
    /// 이것이 어긋나 있어서 파일 넷짜리 `/etc/ld.so.conf.d` 가 `C:\\Windows` 와
    /// 같은 깊이로 계산됐고, 리눅스 플러그인이 근거 없는 폭 경고를 안고
    /// 다녔다 (2026-09-01 AI 시험 ldso-r1).
    #[test]
    fn the_same_place_has_the_same_depth_on_both_platforms() {
        let pairs = [
            ("C:\\", "/"),               // 루트
            ("C:\\Users", "/home"),      // 루트 바로 아래
            ("C:\\Users\\u", "/home/u"), // 그 아래
            // 루트에서 두 칸 아래끼리. `/usr/local/lib` 은 세 칸이라 짝이 아니다.
            ("C:\\Windows\\System32", "/usr/lib"),
        ];
        for (win, posix) in pairs {
            assert_eq!(
                root_depth(win),
                root_depth(posix),
                "{win} 과 {posix} 는 같은 자리인데 깊이가 다르다"
            );
        }
    }

    /// 토큰과 리터럴이 같은 자리를 가리키면 값도 같아야 한다.
    ///
    /// `%HOME%` 은 표에 3으로 못 박혀 있다. 리터럴 `/home/u` 도 3이어야
    /// 같은 자리를 어떻게 적었는지에 따라 경고가 갈리지 않는다.
    #[test]
    fn a_token_and_the_literal_it_stands_for_agree() {
        assert_eq!(root_depth("%HOME%"), Some(3));
        assert_eq!(root_depth("/home/u"), Some(3));
        assert_eq!(root_depth("%USERPROFILE%"), root_depth("C:\\Users\\u"));
    }

    /// 경고 문턱(깊이 2 이하)의 양쪽.
    #[test]
    fn the_warning_threshold_falls_where_it_should() {
        // 넓다 — 경고를 맞아야 한다.
        for wide in ["/", "/etc", "/home", "C:\\", "C:\\Users"] {
            assert!(
                root_depth(wide).is_some_and(|d| d <= 2),
                "{wide} 이 넓은 것으로 잡히지 않는다"
            );
        }
        // 좁다 — 맞으면 안 된다. 첫 줄이 이 회차가 드러낸 자리다.
        for narrow in [
            "/etc/ld.so.conf.d",
            "/usr/local/lib",
            "/usr/share/applications",
            "C:\\Windows\\System32",
        ] {
            assert!(
                root_depth(narrow).is_some_and(|d| d > 2),
                "{narrow} 이 넓은 것으로 잡힌다"
            );
        }
    }
}

mod enumerated_tests {
    use super::super::{check_sha256_literals, lint, Severity};
    use crate::catalog::{EnumeratedField, Subject};
    use crate::manifest::PluginManifest;

    /// 매니페스트 하나. `<PRED>` 자리에 술어를 끼운다.
    fn with(subject: &str, pred: &str) -> PluginManifest {
        let y = format!(
            "schema_version: 1\n\
             id: enum-probe\n\
             version: 1.0.0\n\
             min_core: '1.0.0'\n\
             platforms: [windows]\n\
             name: {{ en: 'enum probe' }}\n\
             scan_roots: ['%LOCALAPPDATA%\\Programs']\n\
             subjects: [{subject}]\n\
             detect:\n\
             \x20 - id: r\n\
             \x20   subject: {subject}\n\
             \x20   where:\n\
             \x20     - {pred}\n\
             verdict: {{ require: 'r' }}\n"
        );
        serde_yaml_ng::from_str(&y).unwrap_or_else(|e| panic!("{e}\n{y}"))
    }

    fn issues(subject: &str, pred: &str) -> Vec<(Severity, String)> {
        lint(&with(subject, pred))
            .into_iter()
            .filter(|i| i.at.ends_with(".value"))
            .map(|i| (i.severity, i.message.to_string()))
            .collect()
    }

    /// **우리가 만드는 전수**를 벗어나면 오류다. 다른 값이 나올 수 없으므로
    /// 그 술어는 어느 기계에서도 참이 되지 않는다.
    #[test]
    fn a_value_our_collector_never_writes_is_an_error() {
        let got = issues("service", "{ field: state, op: equals, value: 'running' }");
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].0, Severity::Error);
        assert!(got[0].1.contains("running"), "{}", got[0].1);
    }

    /// **OS 표기를 그대로 통과시키는 자리**는 경고에 그친다. 전수의 주인이
    /// 우리가 아니라서, 새 값이 나타났을 때 맞는 룰을 막으면 안 된다.
    #[test]
    fn a_value_the_os_owns_is_only_a_warning() {
        let got = issues(
            "firewall_rule",
            "{ field: direction, op: equals, value: 'inbound' }",
        );
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].0, Severity::Warning);
    }

    /// `package.manager` 는 셋이다 — 코어 1.3.0 에서 `rpm` 이 들어왔다. 수집이 적는 값을 전수가
    /// 모르면 **RPM 줄이 전부 린트 오류**가 된다(2026-11-09 · 룰을 쓰다 드러났다).
    #[test]
    fn every_package_manager_the_collector_writes_is_known() {
        for m in ["dpkg", "apk", "rpm"] {
            let got = issues(
                "package",
                &format!("{{ field: manager, op: equals, value: '{m}' }}"),
            );
            assert!(got.is_empty(), "{m}: {got:?}");
        }
        let got = issues("package", "{ field: manager, op: equals, value: 'yum' }");
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].0, Severity::Error);
    }

    /// `sha256` 리터럴 — 자리 표시·대문자는 오류, 한 글자의 반복은 경고, 실제
    /// 지문과 `${…}` 는 조용하다 (`check_sha256_literals`, 2026-10-02).
    #[test]
    fn a_sha256_placeholder_is_an_error_and_a_repeated_digit_is_a_warning() {
        let got = issues(
            "file",
            "{ field: sha256, op: equals, value: 'FILL_IN_sha256_of_the_sample' }",
        );
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].0, Severity::Error);
        assert!(got[0].1.contains("64자"), "{}", got[0].1);

        let upper = "A".repeat(64);
        let got = issues(
            "file",
            &format!("{{ field: sha256, op: equals, value: '{upper}' }}"),
        );
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(
            got[0].0,
            Severity::Error,
            "대문자는 수집이 적는 모양이 아니다"
        );

        let zeros = "0".repeat(64);
        let got = issues(
            "file",
            &format!("{{ field: sha256, op: equals, value: '{zeros}' }}"),
        );
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(
            got[0].0,
            Severity::Warning,
            "모양은 맞되 자리 표시로 보인다"
        );

        let real = "311778aeaef745dbff90e62bc6b368eb209f87e83132328e54ad565dc2ff9411";
        assert!(issues(
            "file",
            &format!("{{ field: sha256, op: equals, value: '{real}' }}")
        )
        .is_empty());
        // `${…}` 는 리터럴이 아니다 — 참조 검사는 따로 울리므로 이 검사만 부른다.
        let mut out = Vec::new();
        check_sha256_literals(
            &with(
                "file",
                "{ field: sha256, op: equals, value: '${seed.digest}' }",
            ),
            &mut out,
        );
        assert!(out.is_empty(), "{out:?}");
    }

    /// `in` 목록은 항목마다 본다 — 자리를 `value[k]` 로 짚는다.
    #[test]
    fn each_sha256_list_entry_is_checked_on_its_own() {
        let real = "311778aeaef745dbff90e62bc6b368eb209f87e83132328e54ad565dc2ff9411";
        let m = with(
            "file",
            &format!("{{ field: sha256, op: in, value: ['{real}', 'FILL_IN'] }}"),
        );
        let got: Vec<_> = lint(&m)
            .into_iter()
            .filter(|i| i.at.contains(".value["))
            .collect();
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].at.ends_with(".value[1]"), "{}", got[0].at);
        assert_eq!(got[0].severity, Severity::Error);
    }

    /// 대소문자는 접는다. Windows 평가가 접으므로 표기 차이로 막으면
    /// **맞는 룰이 막힌다** — 시험 회차 하나가 `allow` 로 정확히 맞혔다.
    #[test]
    fn case_alone_is_not_a_complaint() {
        assert!(issues(
            "firewall_rule",
            "{ field: action, op: equals, value: 'allow' }"
        )
        .is_empty());
    }

    /// 값이 실행 시점에 정해지는 자리와 부분 일치는 재지 않는다.
    #[test]
    fn interpolation_and_partial_matches_are_left_alone() {
        assert!(issues(
            "firewall_rule",
            "{ field: direction, op: equals, value: '${r.x}' }"
        )
        .is_empty());
        assert!(issues(
            "firewall_rule",
            "{ field: direction, op: contains, value: 'bound' }"
        )
        .is_empty());
    }

    /// **전수가 실재하는 필드에 붙어 있는가.** `fields()` 에서 이름이 사라지면
    /// 이 표는 아무것도 막지 않으면서 남는다.
    #[test]
    fn every_enumerated_field_is_a_field_of_that_subject() {
        for e in Subject::ENUMERATED_FIELDS {
            assert!(
                e.subject.fields().contains(&e.field),
                "{}.{} 는 그 subject 의 필드가 아니다",
                e.subject.id(),
                e.field
            );
            assert!(
                !e.values.is_empty(),
                "{}.{} 의 전수가 비었다",
                e.subject.id(),
                e.field
            );
            assert!(
                EnumeratedField::lookup(e.subject, e.field).is_some(),
                "{}.{} 를 lookup 이 못 찾는다",
                e.subject.id(),
                e.field
            );
        }
    }
}

mod wildcard_tests {
    use super::super::{lint, Severity};
    use crate::manifest::PluginManifest;

    const IFEO: &str =
        "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";

    fn roots(rs: &[&str]) -> PluginManifest {
        let list = rs
            .iter()
            .map(|r| format!("  - '{r}'"))
            .collect::<Vec<_>>()
            .join("\n");
        let y = format!(
            r#"schema_version: 1
id: star-probe
version: 1.0.0
min_core: '1.0.0'
platforms: [windows]
name: {{ en: 'star probe' }}
scan_roots:
{list}
subjects: [registry_value]
detect:
  - id: r
    subject: registry_value
    where:
      - {{ field: name, op: equals, value: 'Debugger' }}
verdict: {{ require: 'r' }}
"#
        );
        serde_yaml_ng::from_str(&y).unwrap_or_else(|e| panic!("{e}\n{y}"))
    }

    /// `scan_roots[..]` 자리의 진단만.
    fn at_roots(rs: &[&str]) -> Vec<(Severity, String)> {
        lint(&roots(rs))
            .into_iter()
            .filter(|i| i.at.starts_with("scan_roots["))
            .map(|i| (i.severity, i.message.to_string()))
            .collect()
    }

    /// **값 수집은 재귀하지 않는다.** 하위 키 이름이 미리 정해지지 않는 자리는
    /// 끝의 별표 없이는 도달할 수 없다 — IFEO 가 그렇다.
    #[test]
    fn a_registry_root_may_end_in_a_star() {
        let got = at_roots(&[&format!("{IFEO}\\*")]);
        assert!(got.is_empty(), "{got:?}");
    }

    /// 파일 경로는 그대로 막는다. 전개되지 않아 없는 디렉터리가 되고 0건이 된다.
    #[test]
    fn a_file_root_may_not() {
        let got = at_roots(&["%LOCALAPPDATA%\\*"]);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].0, Severity::Error);
    }

    /// 마지막 칸의 이름 꼴은 받는다 — 그 폴더 바로 아래의 맞는 파일만 고른다(코어 1.2.0).
    /// 얕은 목록이라 깊이 경고도 없다.
    #[test]
    fn a_file_root_may_end_in_a_name_pattern() {
        for r in [
            "%ALLUSERPROFILES%\\AppData\\Local\\Temp\\*.js",
            "C:\\x\\a?.js",
            "C:\\*.lnk",
        ] {
            let got = at_roots(&[r]);
            assert!(got.is_empty(), "{r}: {got:?}");
        }
    }

    /// 이름 칸이 와일드카드뿐이면 '재귀로 다 본다' 로 읽힌다 — 받지 않는다. 폴더 칸의
    /// 와일드카드는 지정 토큰이 함께 있어도 받지 않는다(전에는 토큰이 검사를 건너뛰게 했다).
    #[test]
    fn a_bare_star_or_a_folder_wildcard_is_still_an_error() {
        for r in [
            "C:\\x\\*",
            "C:\\x\\??",
            "C:\\x\\*\\a.js",
            "%ALLUSERPROFILES%\\AppData\\*\\Temp",
        ] {
            let got = at_roots(&[r]);
            assert_eq!(got.len(), 1, "{r}: {got:?}");
            assert_eq!(got[0].0, Severity::Error, "{r}");
        }
    }

    /// 전개기가 **첫 번째** 별표만 펼친다. 둘 이상 쓰면 나머지가 리터럴로 남아 조용히
    /// 0건이 되고, 이름에 섞인 별표(`Run*`)는 펼치지 않는다.
    #[test]
    fn a_second_star_or_a_star_inside_a_name_is_an_error() {
        for r in [
            format!("{IFEO}\\*\\*"),
            "HKLM\\SOFTWARE\\*\\*\\Windows".to_string(),
            "HKLM\\SOFTWARE\\Microsoft\\Run*".to_string(),
            "HKLM\\SOFTWARE\\*x\\Windows".to_string(),
        ] {
            let got = at_roots(&[&r]);
            assert_eq!(got.len(), 1, "{r}: {got:?}");
            assert_eq!(got[0].0, Severity::Error, "{r}");
        }
    }

    /// **가운데의 한 칸 별표는 받는다** (2026-11-12). 전개기가 꼬리를 하위 키마다 붙이므로
    /// 리터럴이 남지 않는다 — NSSM 이 감싸 띄우는 프로그램이 `Services\*\Parameters` 에 있다.
    #[test]
    fn a_registry_root_may_hold_one_star_in_the_middle() {
        for r in [
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\*\\Parameters",
            "HKLM\\SOFTWARE\\*\\Windows",
        ] {
            let got = at_roots(&[r]);
            assert!(got.is_empty(), "{r}: {got:?}");
        }
    }

    /// 가운데 별표도 깊이를 사지 않는다 — `HKLM\*\X` 는 `HKLM\*` 만큼의 키를 읽는다.
    #[test]
    fn a_middle_star_does_not_buy_a_depth_level() {
        let got = at_roots(&["HKLM\\*\\Parameters"]);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].0, Severity::Warning);
    }

    /// 지정 토큰은 그대로 통한다. 이쪽은 별표가 중간에 온다.
    #[test]
    fn the_designated_user_hive_token_still_passes() {
        let got = at_roots(&["HKU\\*\\Software\\Acme\\Thing"]);
        assert!(got.is_empty(), "{got:?}");
    }

    /// **별표는 좁히는 것이 아니라 넓히는 것이다.** 세그먼트가 하나 늘었다고
    /// 깊이를 더 세면 더 넓은 쪽이 조용히 폭 경고를 피한다.
    #[test]
    fn a_trailing_star_does_not_buy_a_depth_level() {
        let bare = at_roots(&["HKLM\\SOFTWARE"]);
        let starred = at_roots(&["HKLM\\SOFTWARE\\*"]);
        assert_eq!(bare.len(), 1, "{bare:?}");
        assert_eq!(bare[0].0, Severity::Warning);
        assert_eq!(
            starred.len(),
            1,
            "별표를 붙였다고 폭 경고가 사라지면 안 된다: {starred:?}"
        );
        assert_eq!(starred[0].0, Severity::Warning);
    }
}

mod reachability_tests {
    use super::super::{lint, Severity};
    use crate::catalog::{Scoping, Subject};
    use crate::manifest::PluginManifest;

    fn probe(roots: &[&str], subjects: &str, subject: &str) -> PluginManifest {
        let list = roots
            .iter()
            .map(|r| format!("  - '{r}'"))
            .collect::<Vec<_>>()
            .join("\n");
        let y = format!(
            r#"schema_version: 1
id: reach-probe
version: 1.0.0
min_core: '1.0.0'
platforms: [windows]
name: {{ en: 'reach probe' }}
scan_roots:
{list}
subjects: [{subjects}]
detect:
  - id: r
    subject: {subject}
    where:
      - {{ field: name, op: equals, value: 'x' }}
verdict: {{ require: 'r' }}
"#
        );
        serde_yaml_ng::from_str(&y).unwrap_or_else(|e| panic!("{e}\n{y}"))
    }

    fn subject_errors(roots: &[&str], subjects: &str, subject: &str) -> Vec<String> {
        lint(&probe(roots, subjects, subject))
            .into_iter()
            .filter(|i| i.severity == Severity::Error && i.at.starts_with("subjects."))
            .map(|i| i.at)
            .collect()
    }

    /// 선언만으로는 모이지 않는다. 레지스트리 루트가 없으면 **언제나 0건**이다.
    #[test]
    fn a_registry_subject_without_a_registry_root_is_an_error() {
        let got = subject_errors(
            &["%LOCALAPPDATA%\\Programs"],
            "registry_value",
            "registry_value",
        );
        assert_eq!(got, vec!["subjects.registry_value".to_string()], "{got:?}");
    }

    /// 반대쪽도 같다 — 레지스트리 루트만 있으면 파일 계열이 0건이다.
    #[test]
    fn a_path_subject_without_a_path_root_is_an_error() {
        let got = subject_errors(&["HKLM\\SOFTWARE\\Acme"], "file", "file");
        assert_eq!(got, vec!["subjects.file".to_string()], "{got:?}");
    }

    /// 둘 다 있으면 조용하다.
    #[test]
    fn both_kinds_present_is_clean() {
        let got = subject_errors(
            &["%LOCALAPPDATA%\\Programs", "HKLM\\SOFTWARE\\Acme"],
            "file, registry_value",
            "file",
        );
        assert!(got.is_empty(), "{got:?}");
    }

    /// **자리가 정해진 subject 는 묻지 않는다.** 물으면 방화벽 규칙 하나를
    /// 보려고 없는 파일 루트를 적게 만든다 — 상한이 넓어질 뿐이다.
    #[test]
    fn a_fixed_subject_is_never_asked_for_a_root() {
        let got = subject_errors(&["HKLM\\SOFTWARE\\Acme"], "firewall_rule", "firewall_rule");
        assert!(got.is_empty(), "{got:?}");
    }

    /// 열아홉이 전부 갈려 있는가. 새 subject 가 기본값으로 조용히 `Fixed` 가
    /// 되면 이 검사가 그 자리를 영영 보지 않는다.
    ///
    /// **못박은 수가 사람을 멈추게 하는 자리다.** 2026-10-27 에 `package` 를
    /// 더하며 여기서 멈췄고, 멈춰서 보고 `Fixed` 를 골랐다 — 패키지 DB 는
    /// `/var/lib/dpkg/status` · `/lib/apk/db/installed` 로 **자리가 정해져
    /// 있어** `scan_roots` 를 보지 않는다.
    ///
    /// 2026-11-12 에 `archive_entry` 를 더하며 다시 멈췄고 `Path` 를 골랐다 — 여는 아카이브는 `file` 이
    /// `scan_roots` 안에서 기록한 파일이라, 경로 루트가 없으면 그 subject 는 아무것도 열지 못한다.
    ///
    /// 2026-11-28 에 `kernel` 을 더하며 다시 멈췄고 `Fixed` 를 골랐다 — 커널이 정한 자리
    /// (`/proc/sys/kernel/osrelease` · `version` · `/proc/version_signature`) 셋만 읽어 `scan_roots` 를 보지
    /// 않는다. 그 자리를 `scan_roots` 에 적게 하면 패키지 DB 자리를 적는 점검 룰마다 /proc 줄이 늘 뿐이다.
    ///
    /// 2026-12-03 에 `firmware` 를 더하며 다시 멈췄고 `Fixed` 를 골랐다 — 커널이 정한 자리(`/sys/class/dmi/id` ·
    /// `/sys/firmware/efi/efivars`)만 이름으로 읽는다. `kernel` 과 같은 까닭이다.
    #[test]
    fn every_subject_declares_how_it_is_scoped() {
        let n = Subject::ALL.len();
        let fixed = Subject::ALL
            .into_iter()
            .filter(|s| matches!(s.info().scoping, Scoping::Fixed))
            .count();
        assert_eq!(n, 24);
        assert_eq!(Subject::ArchiveEntry.info().scoping, Scoping::Path);
        assert_eq!(Subject::Kernel.info().scoping, Scoping::Fixed);
        assert_eq!(Subject::Firmware.info().scoping, Scoping::Fixed);
        // 폴더는 `file` 과 같은 뿌리를 따른다(이슈 #204).
        assert_eq!(Subject::Dir.info().scoping, Scoping::Path);
        // 전부 Fixed 면 이 검사는 아무것도 막지 못한다.
        assert!(fixed < n, "scan_roots 를 받는 subject 가 하나도 없다");
    }
}

mod subject_roots_tests {
    use super::super::{lint, Severity};
    use crate::manifest::PluginManifest;

    /// `subject_roots` 를 붙인 탐침. `narrow` 는 YAML 조각이다.
    fn probe(narrow: &str) -> PluginManifest {
        let y = format!(
            r#"schema_version: 1
id: narrow-probe
version: 1.0.0
min_core: '1.0.0'
platforms: [windows]
name: {{ en: 'narrow probe' }}
scan_roots:
  - 'C:\PROGRAMDATA'
subjects: [file, structured_config]
{narrow}
detect:
  - id: r
    subject: file
    where:
      - {{ field: path, op: exists }}
verdict: {{ require: r }}
"#
        );
        serde_yaml_ng::from_str(&y).expect("탐침 매니페스트")
    }

    fn errors(m: &PluginManifest) -> Vec<String> {
        lint(m)
            .into_iter()
            .filter(|i| i.severity == Severity::Error && i.at.starts_with("subject_roots"))
            .map(|i| format!("{}: {}", i.at, i.message))
            .collect()
    }

    #[test]
    fn a_narrowing_inside_the_ceiling_is_accepted() {
        let m = probe("subject_roots:\n  structured_config: ['C:\\PROGRAMDATA\\Acme']");
        assert!(errors(&m).is_empty(), "{:?}", errors(&m));
    }

    /// **넓히는 길이 없어야 한다.** 이것이 이 기능의 안전 성질 전부다 —
    /// 읽기 권한의 상한이 `scan_roots` 하나로 남는다.
    #[test]
    fn a_narrowing_outside_the_ceiling_is_an_error() {
        let m = probe("subject_roots:\n  structured_config: ['C:\\Windows\\System32']");
        let e = errors(&m);
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("밖이다"), "{e:?}");
    }

    /// 접두가 같아도 **성분 경계**가 아니면 밖이다.
    /// `C:\\ProgramDataX` 는 `C:\\ProgramData` 안이 아니다.
    #[test]
    fn a_sibling_that_merely_shares_a_prefix_is_outside() {
        let m = probe("subject_roots:\n  structured_config: ['C:\\PROGRAMDATAX']");
        assert_eq!(errors(&m).len(), 1, "{:?}", errors(&m));
    }

    #[test]
    fn narrowing_a_subject_that_was_never_declared_is_an_error() {
        let m = probe("subject_roots:\n  text_config: ['C:\\PROGRAMDATA\\Acme']");
        let e = errors(&m);
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("`subjects` 에 없다"), "{e:?}");
    }

    /// 빈 목록은 "아무 데도 보지 않는다" 이고 결과는 조용한 0건이다.
    #[test]
    fn an_empty_narrowing_is_an_error() {
        let m = probe("subject_roots:\n  structured_config: []");
        let e = errors(&m);
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("빈 목록"), "{e:?}");
    }

    /// 자리가 정해진 subject 를 좁혀도 아무 일이 없다. 좁혔다고 믿게 두지 않는다.
    #[test]
    fn narrowing_a_fixed_place_subject_warns() {
        let y = "subject_roots:\n  persistence: ['C:\\PROGRAMDATA\\Acme']";
        let m: PluginManifest = serde_yaml_ng::from_str(&format!(
            r#"schema_version: 1
id: fixed-probe
version: 1.0.0
min_core: '1.0.0'
platforms: [windows]
name: {{ en: 'fixed probe' }}
scan_roots:
  - 'C:\PROGRAMDATA'
subjects: [file, persistence]
{y}
detect:
  - id: r
    subject: file
    where:
      - {{ field: path, op: exists }}
verdict: {{ require: r }}
"#
        ))
        .expect("탐침");
        let w: Vec<String> = lint(&m)
            .into_iter()
            .filter(|i| i.severity == Severity::Warning && i.at.starts_with("subject_roots"))
            .map(|i| i.message.to_string())
            .collect();
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("자리가 정해진"), "{w:?}");
    }

    /// 넓은 루트 경고가 **이미 푼 문제를 지적하지 않는다.**
    ///
    /// 무시되는 경고는 정말 필요한 자리에서도 읽히지 않는다.
    #[test]
    fn the_wide_root_warning_stops_naming_structured_config_once_it_is_narrowed() {
        let wide = probe("");
        let narrowed = probe("subject_roots:\n  structured_config: ['C:\\PROGRAMDATA\\Acme']");
        let says = |m: &PluginManifest| {
            lint(m).into_iter().any(|i| {
                i.message
                    .ko()
                    .contains("structured_config 가 함께 선언돼 있다")
            })
        };
        assert!(says(&wide), "좁히지 않았는데 말하지 않는다");
        assert!(
            !says(&narrowed),
            "이미 좁혔는데 계속 지적한다 — 늑대소년이다"
        );
    }
}

/// **문서가 진단 전부를 덮는가.**
///
/// # 왜 필요한가
///
/// `32-lint-errors.md` 는 `generate.rs` 의 **손으로 적은 사례**를 린트에 태워
/// 만든다. 그래서 진단을 더하면서 사례를 넣지 않으면 **문서만 조용히
/// 침묵한다.** 2026-09-04 에 그랬다 — `check_subject_roots` 로 오류 넷을
/// 더했는데 사례가 없었고, 회차를 준비하다 우연히 발견했다. 그때 응시자에게
/// 가는 꾸러미에는 그 진단의 설명이 없는 채였다.
///
/// # 무엇을 세는가
///
/// **검사 함수**를 센다. 메시지를 세는 것이 더 촘촘하지만, 그러려면 진단마다
/// 안정된 이름을 붙여야 하고 그것은 34곳을 고치는 일이다. 검사 하나가 여러
/// 메시지를 내므로 이 게이트는 *"그 검사를 다루는 사례가 하나는 있다"* 까지만
/// 보증한다 — 그 한계를 여기 적어 둔다.
///
/// # 어떻게 세는가
///
/// 진단은 자기가 어느 검사에서 나왔는지 말하지 않는다. 그래서 **검사를 사례에
/// 직접 태운다.** 제품 코드를 하나도 바꾸지 않고 정확히 셀 수 있는 길이다.
mod doc_coverage_tests {
    use super::super::*;
    use crate::manifest::PluginManifest;

    /// `lint()` 이 부르는 검사 전부. **표가 곧 닫힌 집합이다.**
    ///
    /// `ids` 를 더 받는 넷은 클로저로 모양을 맞춘다.
    #[allow(clippy::type_complexity)]
    fn checks() -> Vec<(
        &'static str,
        Box<dyn Fn(&PluginManifest, &mut Vec<LintIssue>)>,
    )> {
        fn with_ids(
            f: fn(&PluginManifest, &BTreeSet<&str>, &mut Vec<LintIssue>),
        ) -> Box<dyn Fn(&PluginManifest, &mut Vec<LintIssue>)> {
            Box::new(move |m, out| {
                let ids: BTreeSet<&str> = m.detect.iter().map(|r| r.id.as_str()).collect();
                f(m, &ids, out)
            })
        }
        vec![
            (
                "check_duplicate_rule_ids",
                Box::new(check_duplicate_rule_ids),
            ),
            ("check_references", with_ids(check_references)),
            ("check_fields", Box::new(check_fields)),
            (
                "check_unpopulated_fields",
                Box::new(check_unpopulated_fields),
            ),
            ("check_package_fields", Box::new(check_package_fields)),
            ("check_archive_fields", Box::new(check_archive_fields)),
            ("check_enumerated_values", Box::new(check_enumerated_values)),
            ("check_sha256_literals", Box::new(check_sha256_literals)),
            ("check_version_literals", Box::new(check_version_literals)),
            (
                "check_subject_reachability",
                Box::new(check_subject_reachability),
            ),
            ("check_subject_roots", Box::new(check_subject_roots)),
            ("check_text_config_dirs", Box::new(check_text_config_dirs)),
            ("check_regexes", Box::new(check_regexes)),
            (
                "check_reputation_direction",
                Box::new(check_reputation_direction),
            ),
            ("check_remediate_refs", with_ids(check_remediate_refs)),
            (
                "check_collect_extra_refs",
                with_ids(check_collect_extra_refs),
            ),
            (
                "check_collect_extra_globs",
                Box::new(check_collect_extra_globs),
            ),
            (
                "check_yara_without_content",
                Box::new(check_yara_without_content),
            ),
            ("check_restore_named", Box::new(check_restore_named)),
            ("check_from_subject", Box::new(check_from_subject)),
            ("check_restore_defaults", with_ids(check_restore_defaults)),
            ("check_overbroad", Box::new(check_overbroad)),
            ("check_recursive_scope", Box::new(check_recursive_scope)),
            ("check_subject_platform", Box::new(check_subject_platform)),
            ("check_edit_platform", Box::new(check_edit_platform)),
            ("check_name", Box::new(check_name)),
            ("check_product_missing", Box::new(check_product_missing)),
        ]
    }

    /// 위 표가 `lint()` 과 갈라지지 않았는가.
    ///
    /// 검사를 새로 더하고 표에 넣지 않으면 그 검사는 아래 시험을 지나가지
    /// 못한다 — 그러면 이 게이트 자체가 조용히 느슨해진다. **소스를 읽어
    /// 대조한다.**
    #[test]
    fn the_check_table_matches_what_lint_calls() {
        // 시험이 `lint/tests.rs` 로 옮겨 와 소스는 한 칸 위다.
        let src = include_str!("../lint.rs");
        let body = src
            .split("pub fn lint(")
            .nth(1)
            .expect("lint() 를 찾지 못했다");
        let body = &body[..body.find("\n}\n").expect("lint() 의 끝")];

        let mut called: Vec<&str> = Vec::new();
        for line in body.lines() {
            if let Some(i) = line.find("check_") {
                let rest = &line[i..];
                let end = rest.find('(').unwrap_or(rest.len());
                called.push(&rest[..end]);
            }
        }
        called.sort();
        called.dedup();

        let mut listed: Vec<&str> = checks().iter().map(|(n, _)| *n).collect();
        listed.sort();

        assert_eq!(
            called, listed,
            "검사 표가 lint() 과 갈라졌다. 새 검사를 더했다면 `checks()` 에도 넣을 것 — \
             넣지 않으면 그 검사에 사례가 없어도 아무도 말하지 않는다"
        );
    }

    /// **검사마다 사례가 하나는 있는가.**
    ///
    /// 없으면 `32-lint-errors.md` 가 그 진단을 설명하지 않는다. 응시자에게 가는
    /// 꾸러미가 그 문서를 싣고 있으므로, 빠진 검사는 **설명 없는 오류**가 된다.
    #[test]
    fn every_check_has_a_case_in_the_generated_document() {
        let cases: Vec<PluginManifest> = crate::generate::lint_cases()
            .iter()
            .filter_map(|c| serde_yaml_ng::from_str(&c.yaml).ok())
            .collect();
        assert!(
            cases.len() >= 10,
            "파싱된 사례가 {}개뿐이다 — 사례 YAML 이 깨졌나",
            cases.len()
        );

        let mut naked = Vec::new();
        for (name, f) in checks() {
            let fires = cases.iter().any(|m| {
                let mut out = Vec::new();
                f(m, &mut out);
                !out.is_empty()
            });
            if !fires {
                naked.push(name);
            }
        }

        assert!(
            naked.is_empty(),
            "이 검사들을 다루는 사례가 `generate.rs` 에 없다: {}\n\
             그러면 `32-lint-errors.md` 가 그 진단을 설명하지 않고, 그 문서는 \
             응시자에게 가는 꾸러미에 실린다 — **설명 없는 오류**가 된다.\n\
             `lint_cases()` 에 `case(...)` 나 `append(...)` 를 하나 더할 것.",
            naked.join(" · ")
        );
    }
}

/// **한 플랫폼에서만 비는 필드를 다른 플랫폼에 대고 말하지 않는다.**
///
/// 2026-09-05 까지 `NOT_POPULATED_YET` 에 플랫폼 축이 없어서, Windows 플러그인이
/// `signature.trusted` 를 쓰면 *"이 술어는 언제나 거짓이다"* 라는 경고를 받았다.
/// 거짓이었다 — `remedy-wintrust` 가 채우고 청정 코퍼스에 6,689건이 있다.
/// 하필 `22-remediate-recipes.md` 가 **신뢰 서명이 재귀 삭제를 막는다**고
/// 가르치는 바로 그 필드였다.
mod signature_platform_tests {
    use super::super::*;
    use crate::catalog::Platform;
    use crate::manifest::PluginManifest;

    fn probe(platforms: &str, field: &str) -> PluginManifest {
        let y = format!(
            r#"schema_version: 1
id: sig-probe
version: 1.0.0
min_core: '1.0.0'
platforms: [{platforms}]
name: {{ en: 'sig probe' }}
scan_roots: ['%LOCALAPPDATA%\\Programs']
subjects: [file]
detect:
  - id: payload
    subject: file
    where:
      - {{ field: {field}, op: exists }}
verdict: {{ require: payload }}
"#
        );
        serde_yaml_ng::from_str(&y).expect("탐침")
    }

    fn says(m: &PluginManifest, needle: &str) -> bool {
        lint(m).iter().any(|i| i.message.ko().contains(needle))
    }

    #[test]
    fn windows_is_not_told_that_signature_is_dead() {
        let m = probe("windows", "signature.trusted");
        assert!(
            !says(&m, "채우지 않는 필드"),
            "Windows 에서 채워지는 필드를 죽었다고 말한다: {:?}",
            lint(&m).iter().map(|i| i.message.ko()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn linux_is_still_told() {
        let m = probe("linux", "signature.trusted");
        let msgs: Vec<String> = lint(&m)
            .into_iter()
            .map(|i| i.message.to_string())
            .collect();
        assert!(
            msgs.iter().any(|x| x.contains("채우지 않는 필드")),
            "Linux 에서는 정말 비는데 말하지 않는다: {msgs:?}"
        );
        assert!(
            msgs.iter().any(|x| x.contains("linux 에서")),
            "어느 플랫폼인지 말하지 않는다 — '채우지 않는다' 와 'Linux 에서는 \
             채우지 않는다' 는 작성자가 할 일이 다르다: {msgs:?}"
        );
    }

    /// 겸용 플러그인은 **듣는 편이 낫다.** 한쪽에서 죽는다는 사실이 여전히
    /// 그 플러그인의 사실이다.
    #[test]
    fn a_cross_platform_plugin_is_told() {
        let m = probe("windows, linux", "signature.trusted");
        assert!(says(&m, "채우지 않는 필드"), "겸용에게 말하지 않는다");
    }

    /// 어디서나 비는 필드는 플랫폼과 무관하게 말한다.
    #[test]
    fn a_field_empty_everywhere_is_told_on_windows_too() {
        let m = probe("windows", "streams");
        assert!(
            says(&m, "채우지 않는 필드"),
            "어디서나 비는 필드를 말하지 않는다"
        );
    }

    /// 평가기도 같은 사실을 말한다 — **스냅샷이 뜬 기계**를 기준으로.
    #[test]
    fn the_evaluator_asks_about_the_snapshot_platform() {
        let m = probe("windows, linux", "signature.trusted");
        let win = unpopulated_field_uses(&m, &[Platform::Windows]);
        let lin = unpopulated_field_uses(&m, &[Platform::Linux]);
        assert!(win.is_empty(), "Windows 스냅샷에서 죽었다고 한다: {win:?}");
        assert_eq!(lin.len(), 1, "Linux 스냅샷에서 말하지 않는다: {lin:?}");
        assert_eq!(lin[0].only_on, Some(Platform::Linux));
    }

    #[test]
    fn a_name_in_one_language_only_is_an_error() {
        // name 은 고객 화면의 첫 줄이다. `ko` 만 있으면 영어 화면에 한국어
        // 이름이 나오고, 비어 있으면 위협 이름 줄이 조용히 빠진다 (2026-09-06 실측).
        let base: PluginManifest =
            serde_yaml_ng::from_str(crate::generate::LINT_BASE).expect("기준 매니페스트");
        assert!(
            lint(&base).iter().all(|i| !i.at.starts_with("name.")),
            "기준이 걸린다"
        );

        let mut ko_only = base.clone();
        ko_only.name.remove("en");
        let issues: Vec<_> = lint(&ko_only)
            .into_iter()
            .filter(|i| i.at == "name.en")
            .collect();
        assert_eq!(issues.len(), 1, "{issues:?}");
        assert_eq!(issues[0].severity, Severity::Error);

        let mut empty = base.clone();
        empty.name.clear();
        let ats: Vec<String> = lint(&empty)
            .into_iter()
            .filter(|i| i.at.starts_with("name."))
            .map(|i| i.at)
            .collect();
        assert_eq!(ats, vec!["name.ko".to_string(), "name.en".to_string()]);

        let mut blank = base.clone();
        blank.name.insert("en".into(), "   ".into());
        assert!(
            lint(&blank).iter().any(|i| i.at == "name.en"),
            "빈 문자열은 없는 것과 같다"
        );
    }
}

mod glob_tests {
    use super::super::{lint, Severity};
    use crate::manifest::PluginManifest;

    fn probe(subjects: &str, glob: &str) -> PluginManifest {
        let y = format!(
            r#"schema_version: 1
id: glob-probe
version: 1.0.0
min_core: '1.0.0'
platforms: [linux]
name: {{ ko: '글롭 탐침', en: 'glob probe' }}
scan_roots: ['/usr/lib64']
subjects: [{subjects}]
detect:
  - id: r
    subject: file
    where:
      - {{ field: path, op: ends_with, value: '/x' }}
verdict: {{ require: 'r' }}
collect_extra:
  - {{ glob: '{glob}' }}
"#
        );
        serde_yaml_ng::from_str(&y).unwrap_or_else(|e| panic!("{e}\n{y}"))
    }

    fn glob_errors(subjects: &str, glob: &str) -> usize {
        lint(&probe(subjects, glob))
            .into_iter()
            .filter(|i| i.severity == Severity::Error && i.at == "collect_extra[0].glob")
            .count()
    }

    #[test]
    fn a_glob_in_one_folder_inside_the_roots_is_quiet() {
        assert_eq!(glob_errors("file", "/usr/lib64/libkeyutils*"), 0);
    }

    /// 셋 다 오류 없이 **조용한 0건**이 되는 자리다 — 린트가 아니면 아무도 모른다.
    #[test]
    fn a_glob_that_can_pick_nothing_is_an_error() {
        assert_eq!(
            glob_errors("file", "/usr/*/libkeyutils*"),
            1,
            "폴더 쪽 와일드카드"
        );
        assert_eq!(glob_errors("file", "/etc/libkeyutils*"), 1, "scan_roots 밖");
        assert_eq!(glob_errors("file", "libkeyutils*"), 1, "폴더가 없다");
        assert_eq!(
            glob_errors("process", "/usr/lib64/libkeyutils*"),
            1,
            "file 이 없다"
        );
    }
}

/// 두 말 문구 — 영어 화면의 근거 앵커 · 영어 짝 없는 한글 리터럴의 수 · 영어 짝의 글 · 저장소 매니페스트의 영어
/// 화면(2026-12-07).
///
/// 원문을 글자로 찾지 않고 **낱말(토큰)로 읽는다** — 주석은 버리고, 문자열 리터럴은 이스케이프를 푼 글로 보고,
/// `#[cfg(test)]` 항목은 그 자리만 뺀다. 읽는 규칙 밖의 꼴을 만나면 지나치지 않고 멈춘다(닫힌 쪽).
mod two_language_tests {
    use super::super::{doc_anchor, lint};
    use crate::i18n::Lang;
    use crate::manifest::PluginManifest;
    use std::collections::{BTreeMap, BTreeSet};
    use std::ops::Range;
    use std::path::Path;

    fn has_hangul(s: &str) -> bool {
        s.chars().any(|c| {
            matches!(c,
                '\u{1100}'..='\u{11FF}' | '\u{3130}'..='\u{318F}' | '\u{A960}'..='\u{A97F}'
                | '\u{AC00}'..='\u{D7A3}' | '\u{D7B0}'..='\u{D7FF}')
        })
    }

    /// Rust 원문의 낱말 — 이 시험들이 쓰는 만큼만 가른다. 주석은 버리고, 문자열 리터럴(원시 · 바이트 포함)은
    /// 이스케이프를 푼 글로 둔다(원시 문자열은 그대로). 문자 리터럴은 버리고, 수명은 따옴표 하나로 둔다.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Tok {
        Ident(String),
        Str(String),
        Punct(char),
    }

    fn id(s: &str) -> Tok {
        Tok::Ident(s.to_string())
    }

    fn p(c: char) -> Tok {
        Tok::Punct(c)
    }

    /// `"` 뒤에서 시작해 닫는 `"` 까지 — (이스케이프를 원문 그대로 둔 본문, 닫는 따옴표 다음 자리).
    fn quoted(c: &[char], mut i: usize) -> (String, usize) {
        let mut s = String::new();
        while i < c.len() && c[i] != '"' {
            if c[i] == '\\' {
                s.push('\\');
                i += 1;
            }
            if let Some(&x) = c.get(i) {
                s.push(x);
            }
            i += 1;
        }
        (s, i + 1)
    }

    /// 일반 문자열 리터럴의 이스케이프를 푼다 — `\n` · `\r` · `\t` · `\0` · `\\` · `\'` · `\"` · `\xNN` · `\u{…}` 와
    /// 줄 잇기(`\` 뒤 줄바꿈과 그 뒤 빈칸). `"\u{AC00}"` 처럼 적은 한글도 한글로 본다.
    fn unescape(raw: &str) -> String {
        let c: Vec<char> = raw.chars().collect();
        let mut out = String::new();
        let mut i = 0;
        while i < c.len() {
            if c[i] != '\\' || i + 1 == c.len() {
                out.push(c[i]);
                i += 1;
                continue;
            }
            let e = c[i + 1];
            i += 2;
            match e {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '0' => out.push('\0'),
                '\\' | '\'' | '"' => out.push(e),
                'x' => {
                    let hex: String = c[i..(i + 2).min(c.len())].iter().collect();
                    out.extend(u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32));
                    i += 2;
                }
                'u' => {
                    let close = (i..c.len()).find(|&j| c[j] == '}').unwrap_or(c.len());
                    let hex: String = c[(i + 1).min(close)..close]
                        .iter()
                        .filter(|&&x| x != '_')
                        .collect();
                    out.extend(u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32));
                    i = close + 1;
                }
                '\n' | '\r' => {
                    while i < c.len() && c[i].is_whitespace() {
                        i += 1;
                    }
                }
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
        }
        out
    }

    /// 원시 문자열의 닫는 `"` 자리 — `#` 가 `hashes` 개 따라야 닫힌다.
    fn raw_close(c: &[char], from: usize, hashes: usize) -> usize {
        (from..c.len())
            .find(|&j| c[j] == '"' && (1..=hashes).all(|k| c.get(j + k) == Some(&'#')))
            .unwrap_or(c.len())
    }

    fn lex(src: &str) -> Vec<Tok> {
        let c: Vec<char> = src.chars().collect();
        let mut out = Vec::new();
        let mut i = 0;
        while i < c.len() {
            let (ch, next) = (c[i], c.get(i + 1).copied());
            if ch.is_whitespace() {
                i += 1;
            } else if ch == '/' && next == Some('/') {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
            } else if ch == '/' && next == Some('*') {
                let mut depth = 0usize;
                while i < c.len() {
                    if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                        depth += 1;
                        i += 2;
                    } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                        depth -= 1;
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            } else if ch == '"' {
                let (s, end) = quoted(&c, i + 1);
                out.push(Tok::Str(unescape(&s)));
                i = end;
            } else if ch == '\'' && next == Some('\\') {
                // '\n' · '\'' · '\u{AC00}'
                i += 3;
                while i < c.len() && c[i] != '\'' {
                    i += 1;
                }
                i += 1;
            } else if ch == '\'' && c.get(i + 2) == Some(&'\'') {
                i += 3;
            } else if ch.is_alphanumeric() || ch == '_' {
                let start = i;
                while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') {
                    i += 1;
                }
                let word: String = c[start..i].iter().collect();
                let hashes = c[i..].iter().take_while(|&&x| x == '#').count();
                if matches!(word.as_str(), "r" | "br") && c.get(i + hashes) == Some(&'"') {
                    let close = raw_close(&c, i + hashes + 1, hashes);
                    out.push(Tok::Str(c[i + hashes + 1..close].iter().collect()));
                    i = close + 1 + hashes;
                } else if word == "b" && c.get(i) == Some(&'"') {
                    let (s, end) = quoted(&c, i + 1);
                    out.push(Tok::Str(unescape(&s)));
                    i = end;
                } else {
                    out.push(Tok::Ident(word));
                }
            } else {
                out.push(Tok::Punct(ch));
                i += 1;
            }
        }
        out
    }

    /// 여는 괄호(`(` · `[` · `{`) 자리에서 그 짝이 닫힌 다음 자리.
    fn after_group(t: &[Tok], open: usize) -> usize {
        let mut depth = 0usize;
        for (k, tok) in t.iter().enumerate().skip(open) {
            match tok {
                Tok::Punct('(' | '[' | '{') => depth += 1,
                Tok::Punct(')' | ']' | '}') => {
                    depth -= 1;
                    if depth == 0 {
                        return k + 1;
                    }
                }
                _ => {}
            }
        }
        t.len()
    }

    /// 닫는 괄호 자리에서 그 짝이 열린 자리.
    fn group_open(t: &[Tok], close: usize) -> usize {
        let mut depth = 0usize;
        for k in (0..=close).rev() {
            match &t[k] {
                Tok::Punct(')' | ']' | '}') => depth += 1,
                Tok::Punct('(' | '[' | '{') => {
                    depth -= 1;
                    if depth == 0 {
                        return k;
                    }
                }
                _ => {}
            }
        }
        0
    }

    /// 이 자리를 감싼 여는 괄호의 자리.
    fn enclosing(t: &[Tok], k: usize) -> Option<usize> {
        let mut depth = 0usize;
        for j in (0..k).rev() {
            match &t[j] {
                Tok::Punct(')' | ']' | '}') => depth += 1,
                Tok::Punct('(' | '[' | '{') if depth == 0 => return Some(j),
                Tok::Punct('(' | '[' | '{') => depth -= 1,
                _ => {}
            }
        }
        None
    }

    /// `<` 자리에서 짝 `>` 의 다음 자리(`->` · `=>` 의 `>` 는 세지 않는다).
    fn after_angles(t: &[Tok], open: usize) -> usize {
        let mut depth = 0usize;
        for k in open..t.len() {
            match &t[k] {
                Tok::Punct('<') => depth += 1,
                Tok::Punct('>') if !matches!(&t[k - 1], Tok::Punct('-' | '=')) => {
                    depth -= 1;
                    if depth == 0 {
                        return k + 1;
                    }
                }
                _ => {}
            }
        }
        t.len()
    }

    /// 범위를 최상위 쉼표로 가른다. `angles` 면 `<…>` 안의 쉼표도 넘긴다(타입 자리 — 식에서는 `<` 가 비교일 수 있다).
    fn split_top(t: &[Tok], inner: Range<usize>, angles: bool) -> Vec<Range<usize>> {
        let (mut out, mut depth, mut start) = (Vec::new(), 0i32, inner.start);
        for k in inner.clone() {
            match &t[k] {
                Tok::Punct('(' | '[' | '{') => depth += 1,
                Tok::Punct(')' | ']' | '}') => depth -= 1,
                Tok::Punct('<') if angles => depth += 1,
                Tok::Punct('>') if angles && !matches!(&t[k - 1], Tok::Punct('-' | '=')) => {
                    depth -= 1
                }
                Tok::Punct(',') if depth == 0 => {
                    out.push(start..k);
                    start = k + 1;
                }
                _ => {}
            }
        }
        if start < inner.end {
            out.push(start..inner.end);
        }
        out
    }

    /// 여는 괄호 자리에서 최상위 인자마다의 자리.
    fn arg_ranges(t: &[Tok], open: usize) -> Vec<Range<usize>> {
        split_top(t, open + 1..after_group(t, open) - 1, false)
    }

    /// `#[cfg(test)]` 뒤(다른 속성 다음)에 올 수 있는 항목의 머리 — `pub` 은 `pub(…)` 까지 건너 이 가운데 하나가
    /// 와야 한다. 이 밖(필드 · 변형 · 갈래 · 문장)이면 그 자리의 끝을 낱말로 가를 수 없어 뒤의 운영 코드까지 지울 수
    /// 있으므로 멈춘다.
    const ITEM_HEADS: [&str; 11] = [
        "mod",
        "fn",
        "use",
        "impl",
        "const",
        "static",
        "struct",
        "enum",
        "type",
        "trait",
        "macro_rules",
    ];

    /// `#[cfg(test)]` 이 붙은 항목(시험 모듈 · 시험용 함수 · `mod tests;`)을 뺀 낱말과, 그 꼴로 선언한 파일
    /// 모듈의 이름(`mod tests;` 의 `tests`). 항목이 아닌 자리에 붙은 `#[cfg(test)]` 은 멈춘다.
    fn without_tests(t: Vec<Tok>) -> (Vec<Tok>, Vec<String>) {
        let attr = [
            p('#'),
            p('['),
            id("cfg"),
            p('('),
            id("test"),
            p(')'),
            p(']'),
        ];
        let (mut out, mut test_mods) = (Vec::new(), Vec::new());
        let mut i = 0;
        while i < t.len() {
            if !t[i..].starts_with(&attr) {
                out.push(t[i].clone());
                i += 1;
                continue;
            }
            let at = i;
            i += attr.len();
            while t.get(i) == Some(&p('#')) {
                i = after_group(&t, i + 1);
            }
            let start = i;
            let mut head = i;
            if t.get(head) == Some(&id("pub")) {
                head += 1;
                if t.get(head) == Some(&p('(')) {
                    head = after_group(&t, head);
                }
            }
            let near = &t[at..(at + 24).min(t.len())];
            assert!(
                matches!(t.get(head), Some(Tok::Ident(h)) if ITEM_HEADS.contains(&h.as_str())),
                "#[cfg(test)] 이 항목이 아닌 자리(필드 · 변형 · 갈래 · 문장)에 붙었다 — 이 시험은 그 끝을 가르지 \
                 못해 뒤의 운영 코드까지 뺄 수 있다. 시험용 값은 시험 모듈 안에 둔다: {near:?}"
            );
            let mut depth = 0i32;
            let end = loop {
                match t.get(i) {
                    None => break i,
                    Some(Tok::Punct('(' | '[')) => depth += 1,
                    Some(Tok::Punct(')' | ']')) => depth -= 1,
                    Some(Tok::Punct(';')) if depth == 0 => break i + 1,
                    Some(Tok::Punct('{')) if depth == 0 => break after_group(&t, i),
                    Some(Tok::Punct('}')) if depth == 0 => depth = -1,
                    _ => {}
                }
                assert!(
                    depth >= 0,
                    "#[cfg(test)] 항목의 끝을 찾기 전에 감싼 괄호가 닫혔다: {near:?}"
                );
                i += 1;
            };
            if let [.., Tok::Ident(m), Tok::Ident(name), Tok::Punct(';')] = &t[start..end] {
                if m == "mod" {
                    test_mods.push(name.clone());
                }
            }
            i = end;
        }
        (out, test_mods)
    }

    /// 이 파일이 선언한 하위 모듈의 폴더 — `lib.rs` · `mod.rs` 는 같은 폴더, `x.rs` 는 `x/`.
    fn module_dir(rel: &str) -> String {
        match rel.rsplit_once('/') {
            _ if rel == "lib.rs" => String::new(),
            Some((d, "mod.rs")) => format!("{d}/"),
            _ => format!("{}/", rel.trim_end_matches(".rs")),
        }
    }

    /// 이 크레이트의 원문 — `src` 아래 `.rs` 마다 시험 항목을 뺀 낱말. 이름은 `src` 에서의 상대 경로(`lint.rs`).
    /// `#[cfg(test)] mod 이름;` 으로 선언된 파일 모듈(`lint/tests.rs`)과 그 아래는 빼고, 뺀 모듈을 함께 준다.
    fn crate_sources() -> (BTreeMap<String, Vec<Tok>>, BTreeSet<String>) {
        fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).expect("src 폴더").flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        walk(&src, &mut files);
        let (mut kept, mut test_mods) = (BTreeMap::new(), BTreeSet::new());
        for f in files {
            let rel: Vec<String> = f
                .strip_prefix(&src)
                .expect("src 아래")
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            let rel = rel.join("/");
            let dir = module_dir(&rel);
            let (toks, mods) = without_tests(lex(&std::fs::read_to_string(&f).expect("원문")));
            test_mods.extend(mods.into_iter().map(|m| format!("{dir}{m}")));
            kept.insert(rel, toks);
        }
        kept.retain(|rel: &String, _| {
            !test_mods
                .iter()
                .any(|m| *rel == format!("{m}.rs") || rel.starts_with(&format!("{m}/")))
        });
        (kept, test_mods)
    }

    /// `경로(` 로 부르는 자리마다 여는 괄호의 자리. 경로는 `::` 로 잇는 이름들(`["Text", "new"]`)이고, 메서드
    /// (`.err(`) · 정의(`fn err(`)는 뺀다.
    fn call_sites(t: &[Tok], path: &[&str]) -> Vec<usize> {
        let mut want: Vec<Tok> = Vec::new();
        for (n, seg) in path.iter().enumerate() {
            if n > 0 {
                want.extend([p(':'), p(':')]);
            }
            want.push(id(seg));
        }
        want.push(p('('));
        (0..t.len())
            .filter(|&k| t[k..].starts_with(&want))
            .filter(|&k| k == 0 || (t[k - 1] != p('.') && t[k - 1] != id("fn")))
            .map(|k| k + want.len() - 1)
            .collect()
    }

    /// `impl` 블록마다 (타입 이름, 본문 자리) — `impl 트레잇 for 타입` 은 타입의 이름이다. 인자 · 반환 타입 자리의
    /// `impl 트레잇` 은 블록이 아니다.
    fn impls(t: &[Tok]) -> Vec<(String, Range<usize>)> {
        let mut out = Vec::new();
        for k in 0..t.len() {
            let item_start = k == 0
                || matches!(&t[k - 1], Tok::Punct('}' | ';' | ']' | '{'))
                || t[k - 1] == id("unsafe");
            if t[k] != id("impl") || !item_start {
                continue;
            }
            let mut j = k + 1;
            if t.get(j) == Some(&p('<')) {
                j = after_angles(t, j);
            }
            let Some(brace) = (j..t.len()).find(|&x| matches!(&t[x], Tok::Punct('{' | ';'))) else {
                continue;
            };
            if t[brace] != p('{') {
                continue;
            }
            let head = &t[j..brace];
            let ty = match head.iter().position(|x| *x == id("for")) {
                Some(f) => &head[f + 1..],
                None => head,
            };
            let ty = &ty[..ty
                .iter()
                .position(|x| *x == p('<') || *x == id("where"))
                .unwrap_or(ty.len())];
            if let Some(Tok::Ident(name)) = ty.iter().rev().find(|x| matches!(x, Tok::Ident(_))) {
                out.push((name.clone(), brace..after_group(t, brace)));
            }
        }
        out
    }

    /// 원문의 `fn` 하나.
    struct Func {
        name: String,
        /// `pub` · `pub(…)` — 크레이트 어디서나 부를 수 있다.
        public: bool,
        /// 매개변수 목록(괄호 안)과 매개변수마다의 자리.
        param_list: Range<usize>,
        params: Vec<Range<usize>>,
        /// 본문(중괄호 포함). 선언만 있으면 빈 자리.
        body: Range<usize>,
        /// 감싼 `impl` 의 타입 이름.
        owner: Option<String>,
    }

    fn funcs(t: &[Tok]) -> Vec<Func> {
        let blocks = impls(t);
        let mut out = Vec::new();
        for k in 0..t.len().saturating_sub(1) {
            let (Tok::Ident(f), Tok::Ident(name)) = (&t[k], &t[k + 1]) else {
                continue;
            };
            if f != "fn" {
                continue;
            }
            let mut j = k + 2;
            if t.get(j) == Some(&p('<')) {
                j = after_angles(t, j);
            }
            if t.get(j) != Some(&p('(')) {
                continue;
            }
            let close = after_group(t, j);
            let mut body = close..close;
            let mut depth = 0i32;
            for x in close..t.len() {
                match &t[x] {
                    Tok::Punct('(' | '[') => depth += 1,
                    Tok::Punct(')' | ']') => depth -= 1,
                    Tok::Punct('{') if depth == 0 => {
                        body = x..after_group(t, x);
                        break;
                    }
                    Tok::Punct(';') if depth == 0 => break,
                    _ => {}
                }
            }
            let mut b = k;
            while b > 0
                && matches!(&t[b - 1], Tok::Ident(q) if ["const", "async", "unsafe"].contains(&q.as_str()))
            {
                b -= 1;
            }
            if b > 0 && t[b - 1] == p(')') {
                b = group_open(t, b - 1);
            }
            out.push(Func {
                name: name.clone(),
                public: b > 0 && t[b - 1] == id("pub"),
                param_list: j..close,
                params: split_top(t, j + 1..close - 1, true),
                body,
                owner: blocks
                    .iter()
                    .filter(|(_, r)| r.contains(&k))
                    .min_by_key(|(_, r)| r.len())
                    .map(|(n, _)| n.clone()),
            });
        }
        out
    }

    /// `struct` · `enum` 의 본문 — 필드 선언(`doc: Option<…>`)이 놓이는 자리.
    fn type_bodies(t: &[Tok]) -> Vec<Range<usize>> {
        (0..t.len())
            .filter(|&k| t[k] == id("struct") || t[k] == id("enum"))
            .filter_map(|k| {
                let brace = (k..t.len()).find(|&x| matches!(&t[x], Tok::Punct('{' | ';' | '(')))?;
                (t[brace] == p('{')).then(|| brace..after_group(t, brace))
            })
            .collect()
    }

    /// `use` 문 안의 이름인가 — 앞으로 `;` · `}` 를 만나기 전에 `use` 가 있다.
    fn in_use(t: &[Tok], k: usize) -> bool {
        for j in (0..k).rev() {
            match &t[j] {
                Tok::Punct(';' | '}') => return false,
                Tok::Ident(u) if u == "use" => return true,
                _ => {}
            }
        }
        false
    }

    /// 그 범위 안의 문자열 리터럴 — (자리, 글).
    fn strs(t: &[Tok], r: Range<usize>) -> impl Iterator<Item = (usize, &str)> {
        r.filter_map(move |k| match &t[k] {
            Tok::Str(s) => Some((k, s.as_str())),
            _ => None,
        })
    }

    /// format 자리 표시(`{…}`)를 뗀 글 — `{{` · `}}` 는 글자 그대로 남긴다.
    fn without_placeholders(s: &str) -> String {
        let (mut out, mut it) = (String::new(), s.chars().peekable());
        while let Some(ch) = it.next() {
            match ch {
                '{' | '}' if it.peek() == Some(&ch) => {
                    it.next();
                    out.push(ch);
                }
                '{' => {
                    for x in it.by_ref() {
                        if x == '}' {
                            break;
                        }
                    }
                }
                _ => out.push(ch),
            }
        }
        out
    }

    /// 영어 짝으로 읽히는 인자인가 — 그 안의 문자열 리터럴 모두(`format!` 의 인자까지 · 이스케이프를 푼 글)에
    /// 한글이 없고, 자리 표시를 뗀 글에 ASCII 글자가 하나 이상 있다. 아니면 그 까닭.
    fn english(t: &[Tok], r: Range<usize>) -> Result<(), String> {
        let lits: Vec<&str> = strs(t, r.clone()).map(|(_, s)| s).collect();
        if let Some(s) = lits.iter().find(|s| has_hangul(s)) {
            return Err(format!("한글이 있다: {s:?}"));
        }
        if !lits.iter().any(|s| {
            without_placeholders(s)
                .chars()
                .any(|c| c.is_ascii_alphabetic())
        }) {
            return Err(format!("영어 글자가 든 리터럴이 없다: {:?}", &t[r]));
        }
        Ok(())
    }

    /// 두 말을 받아 짓는 타입 — `Text`(문구)와 그 `const` 짝 `StaticText`(카탈로그의 표 칸).
    const TWO_LANGUAGE_TYPES: [&str; 2] = ["Text", "StaticText"];

    /// `Text::new(` · `StaticText::new(` 를 부르는 자리 — 경로(`Text::new` · `crate::i18n::Text::new`)와, `i18n.rs`
    /// 의 `impl Text` · `impl StaticText` 안의 `Self::new`.
    fn text_new_sites(file: &str, t: &[Tok]) -> Vec<usize> {
        let mut sites = Vec::new();
        for ty in TWO_LANGUAGE_TYPES {
            sites.extend(call_sites(t, &[ty, "new"]));
        }
        if file == "i18n.rs" {
            for (_, r) in impls(t)
                .into_iter()
                .filter(|(n, _)| TWO_LANGUAGE_TYPES.contains(&n.as_str()))
            {
                sites.extend(
                    call_sites(t, &["Self", "new"])
                        .into_iter()
                        .filter(|k| r.contains(k)),
                );
            }
        }
        sites
    }

    /// 두 말 짝 — (한국어 인자, 영어 인자, 꼴). `Text::new(ko, en)` · `StaticText::new(ko, en)` · `lang.t(ko, en)` ·
    /// `lang.pick(ko, en)` · `Lang::t(lang, ko, en)` · `Lang::pick(lang, ko, en)` · `i18n::t(ko, en)`.
    /// `….with_tail(ko, en)` 은 짝 꼴로 읽지 않는다 — 그 한국어 꼬리(`from_schema` 의 하나)는 셈에 남는다. 그 영어
    /// 꼬리는 `english_halves_of_two_language_texts_have_no_hangul` 이 영어 짝으로 읽는다(`with_tail_sites`).
    fn pairs(file: &str, t: &[Tok]) -> Vec<(Range<usize>, Range<usize>, &'static str)> {
        let mut out = Vec::new();
        let mut take = |open: usize, skip: usize, form: &'static str| {
            let a = arg_ranges(t, open);
            if a.len() == skip + 2 {
                out.push((a[skip].clone(), a[skip + 1].clone(), form));
            }
        };
        for open in text_new_sites(file, t) {
            take(open, 0, "Text::new");
        }
        for (path, skip) in [
            (&["Lang", "t"][..], 1),
            (&["Lang", "pick"][..], 1),
            (&["i18n", "t"][..], 0),
        ] {
            for open in call_sites(t, path) {
                take(open, skip, "lang");
            }
        }
        for k in 0..t.len().saturating_sub(3) {
            if let [Tok::Ident(r), Tok::Punct('.'), Tok::Ident(m), Tok::Punct('('), ..] = &t[k..] {
                if r == "lang" && (m == "t" || m == "pick") {
                    take(k + 3, 0, "lang");
                }
            }
        }
        out
    }

    /// 근거 앵커 — 파일마다 그 리터럴의 낱말 자리와, 모은 값.
    #[derive(Default)]
    struct Anchors {
        at: BTreeMap<String, BTreeSet<usize>>,
        values: BTreeSet<String>,
    }

    impl Anchors {
        fn add(&mut self, file: &str, t: &[Tok], k: usize) {
            let Tok::Str(v) = &t[k] else {
                panic!("{file}: 앵커 자리가 리터럴이 아니다: {:?}", t[k]);
            };
            self.at.entry(file.to_string()).or_default().insert(k);
            self.values.insert(v.clone());
        }
    }

    /// `doc: &'static str` 매개변수(근거 앵커를 받는 자리)인가.
    fn is_doc_param(param: &[Tok]) -> bool {
        let param = param.strip_prefix(&[id("mut")]).unwrap_or(param);
        param == [id("doc"), p(':'), p('&'), p('\''), id("static"), id("str")]
    }

    /// 근거 앵커를 받는 fn — 정의한 파일 · 그 fn · 근거 인자의 순번 · 메서드인가.
    struct DocFn<'a> {
        file: &'a str,
        f: Func,
        index: usize,
        has_self: bool,
    }

    /// 그 fn 을 부르는 자리 — (여는 괄호, 근거 인자의 순번). 부르지 않고 이름을 쓰는 자리(함수로 넘기기 · 별칭)는
    /// 멈춘다 — 이 시험이 보지 못하는 앵커가 생기지 않게.
    fn doc_calls(file: &str, t: &[Tok], d: &DocFn) -> Vec<(usize, usize)> {
        let blocks = impls(t);
        let mut out = Vec::new();
        for k in (0..t.len()).filter(|&k| t[k] == id(&d.f.name)) {
            let prev = |n: usize| k.checked_sub(n).map(|j| &t[j]);
            if prev(1) == Some(&id("fn")) {
                continue;
            }
            let qualifier = match (prev(1), prev(2), prev(3)) {
                (Some(Tok::Punct(':')), Some(Tok::Punct(':')), Some(Tok::Ident(q))) => {
                    Some(q.as_str())
                }
                _ => None,
            };
            let called = t.get(k + 1) == Some(&p('('));
            let ours = match &d.f.owner {
                None => {
                    prev(1) != Some(&p('.'))
                        && !qualifier.is_some_and(|q| q.starts_with(|c: char| c.is_uppercase()))
                }
                Some(owner) => {
                    qualifier == Some(owner.as_str())
                        || (qualifier == Some("Self")
                            && file == d.file
                            && blocks.iter().any(|(n, r)| n == owner && r.contains(&k)))
                }
            };
            let method = d.has_self && prev(1) == Some(&p('.'));
            if (ours || method) && called {
                out.push((k + 1, if method { d.index - 1 } else { d.index }));
            } else if ours && t.get(k + 1) != Some(&p('!')) && !in_use(t, k) {
                let near = &t[k.saturating_sub(4)..(k + 4).min(t.len())];
                panic!(
                    "{file}: 근거를 받는 {} 를 부르지 않고 쓴다(함수로 넘기기 · 별칭) — 이 시험이 그 근거를 읽지 \
                     못한다. 그 자리에서 불러 근거를 리터럴로 준다: {near:?}",
                    d.f.name
                );
            }
        }
        out
    }

    /// 이름이 `GUIDE` · `DOC` 로 끝나는 상수 — 근거 자리에 이름으로 놓을 수 있는 유일한 상수다.
    fn anchor_const(name: &str) -> bool {
        name.ends_with("GUIDE") || name.ends_with("DOC")
    }

    /// 근거 앵커 — **앵커가 놓이는 자리에서 뽑는다.** 이 크레이트 전부에서:
    ///
    /// - `doc: &'static str` 매개변수를 가진 fn(`err` · `warn` · `SchemaIssue::new` 를 이름으로 적지 않는다)을 찾아,
    ///   부르는 자리마다 그 인자 — 리터럴 · `GUIDE`/`DOC` 상수 · 감싼 fn 의 `doc` 매개변수 가운데 하나.
    /// - 필드 자리 `doc:` · `.doc =` 의 값 — `Some(리터럴)` · `Some(GUIDE/DOC 상수)` · `None` · `Some(doc)`(doc
    ///   매개변수) · `x.doc`(다른 문제의 근거) 가운데 하나.
    /// - 이름이 `GUIDE` · `DOC` 로 끝나는 상수의 값(리터럴 하나).
    ///
    /// 이 밖의 꼴(다른 상수 · 식 · 지역 변수 · 줄여 쓴 필드 · 함수로 넘기기)은 멈춘다 — 보지 못하는 앵커가 없게.
    fn anchors(sources: &BTreeMap<String, Vec<Tok>>) -> Anchors {
        let mut a = Anchors::default();
        let mut consts = BTreeSet::new();
        for (file, t) in sources {
            for k in 0..t.len().saturating_sub(1) {
                let (Tok::Ident(c), Tok::Ident(name)) = (&t[k], &t[k + 1]) else {
                    continue;
                };
                if c != "const" || !anchor_const(name) {
                    continue;
                }
                let semi = (k..t.len()).find(|&x| t[x] == p(';')).expect("const 의 ;");
                assert!(
                    matches!(&t[semi - 1], Tok::Str(_)) && t[semi - 2] == p('='),
                    "{file}: const {name} 의 값이 리터럴 하나가 아니다"
                );
                consts.insert(name.clone());
                a.add(file, t, semi - 1);
            }
        }
        let mut doc_fns = Vec::new();
        for (file, t) in sources {
            for f in funcs(t) {
                let Some(index) = f.params.iter().position(|r| is_doc_param(&t[r.clone()])) else {
                    continue;
                };
                let has_self = f
                    .params
                    .first()
                    .is_some_and(|r| t[r.clone()].last() == Some(&id("self")));
                for k in f.body.clone() {
                    if t[k] == id("let") {
                        let bound = t[k + 1..].strip_prefix(&[id("mut")]).unwrap_or(&t[k + 1..]);
                        assert!(
                            bound.first() != Some(&id("doc")),
                            "{file}: {} 가 doc 매개변수를 지역 변수로 가린다",
                            f.name
                        );
                    }
                }
                doc_fns.push(DocFn {
                    file: file.as_str(),
                    f,
                    index,
                    has_self,
                });
            }
        }
        assert!(
            doc_fns.len() >= 3,
            "근거를 받는 fn 을 {}개만 찾았다 — 판정이 공허하다",
            doc_fns.len()
        );
        let in_doc_fn = |file: &str, k: usize| {
            doc_fns
                .iter()
                .any(|d| d.file == file && d.f.body.contains(&k))
        };
        for d in &doc_fns {
            let scope = module_dir(d.file);
            for (file, t) in sources
                .iter()
                .filter(|(f, _)| d.f.public || f.as_str() == d.file || f.starts_with(&scope))
            {
                for (open, arg) in doc_calls(file, t, d) {
                    let args = arg_ranges(t, open);
                    let Some(r) = args.get(arg) else {
                        panic!("{file}: {} 의 근거 인자가 없다: {args:?}", d.f.name);
                    };
                    match &t[r.clone()] {
                        [Tok::Str(_)] => a.add(file, t, r.start),
                        [Tok::Ident(c)] if consts.contains(c) => {}
                        [Tok::Ident(v)] if v == "doc" && in_doc_fn(file, r.start) => {}
                        other => panic!(
                            "{file}: {} 의 근거 인자를 읽지 못한다 — 리터럴이나 GUIDE · DOC 상수로 둔다: {other:?}",
                            d.f.name
                        ),
                    }
                }
            }
        }
        for (file, t) in sources {
            let decls: Vec<Range<usize>> = funcs(t)
                .into_iter()
                .map(|f| f.param_list)
                .chain(type_bodies(t))
                .collect();
            for k in (0..t.len()).filter(|&k| t[k] == id("doc")) {
                let (before, after, then) =
                    (k.checked_sub(1).map(|j| &t[j]), t.get(k + 1), t.get(k + 2));
                let value = if after == Some(&p(':'))
                    && then != Some(&p(':'))
                    && before != Some(&p('.'))
                {
                    if decls.iter().any(|r| r.contains(&k)) {
                        continue;
                    }
                    k + 2
                } else if before == Some(&p('.')) && after == Some(&p('=')) && then != Some(&p('='))
                {
                    k + 2
                } else if matches!(before, Some(Tok::Punct('{' | ',')))
                    && matches!(after, Some(Tok::Punct(',' | '}')))
                    && enclosing(t, k).is_some_and(|o| t[o] == p('{'))
                {
                    panic!("{file}: 필드 doc 을 줄여 쓴다(`{{ doc }}`) — 근거를 doc: Some(…) 로 적는다");
                } else {
                    continue;
                };
                let mut end = value;
                let mut depth = 0i32;
                while end < t.len() {
                    match &t[end] {
                        Tok::Punct('(' | '[' | '{') => depth += 1,
                        Tok::Punct(')' | ']' | '}') if depth == 0 => break,
                        Tok::Punct(')' | ']' | '}') => depth -= 1,
                        Tok::Punct(',' | ';') if depth == 0 => break,
                        _ => {}
                    }
                    end += 1;
                }
                match &t[value..end] {
                    [Tok::Ident(s), Tok::Punct('('), Tok::Str(_), Tok::Punct(')')] if s == "Some" => {
                        a.add(file, t, value + 2)
                    }
                    [Tok::Ident(s), Tok::Punct('('), Tok::Ident(c), Tok::Punct(')')]
                        if s == "Some" && consts.contains(c) => {}
                    [Tok::Ident(s), Tok::Punct('('), Tok::Ident(v), Tok::Punct(')')]
                        if s == "Some" && v == "doc" && in_doc_fn(file, k) => {}
                    [Tok::Ident(n)] if n == "None" => {}
                    [Tok::Ident(_), Tok::Punct('.'), Tok::Ident(v)] if v == "doc" => {}
                    other => panic!(
                        "{file}: 근거 칸 doc 의 값을 읽지 못한다 — Some(리터럴) · Some(GUIDE/DOC 상수) · None · \
                         Some(doc) · x.doc 가운데 하나로 둔다: {other:?}"
                    ),
                }
            }
        }
        a
    }

    /// **영어 화면의 근거 앵커에 한글이 없다** — 크레이트 원문에서 앵커가 놓이는 자리의 값을 모두 뽑아
    /// 옮긴다([`anchors`]). 앞으로 더하는 앵커도 꼴과 무관하게 여기 걸린다(옮기는 규칙 밖의 한글이면 실패 · 읽지
    /// 못하는 꼴이면 멈춤).
    #[test]
    fn every_doc_anchor_has_no_hangul_in_english() {
        let (sources, _) = crate_sources();
        let all = anchors(&sources).values;
        assert!(
            all.len() >= 20,
            "앵커를 거의 못 찾았다 — 판정이 공허하다: {all:?}"
        );
        for want in [
            "설계-03 §3 5층",
            "docs/plugin-guide/30-antipatterns.md#재귀-삭제",
            "10-manifest.md",
            "docs/plugin-guide/10-manifest.md",
            "설계-04 §1",
        ] {
            assert!(all.contains(want), "{want} 를 못 찾았다: {all:?}");
        }
        for a in &all {
            assert_eq!(doc_anchor(a, Lang::Ko), a.as_str(), "한국어는 그대로");
            let en = doc_anchor(a, Lang::En);
            assert!(!has_hangul(&en), "영어 앵커에 한글이 있다: {a} → {en}");
        }
    }

    /// 옮기는 규칙 — `설계-NN` 은 `design-NN`(번호 · 절 그대로 · 제품의 다른 영어 문구와 같은 꼴), `N층` 은
    /// `layer N`, 경로 뒤 한글 절 이름은 뗀다.
    #[test]
    fn doc_anchors_move_by_the_rule() {
        for (ko, en) in [
            ("설계-02 §3", "design-02 §3"),
            ("설계-09 P12", "design-09 P12"),
            ("설계-02 §6-1", "design-02 §6-1"),
            ("설계-09 §3.3", "design-09 §3.3"),
            ("설계-03 §4", "design-03 §4"),
            ("설계-03 §3 5층", "design-03 §3 layer 5"),
            ("설계-03 §3 2층", "design-03 §3 layer 2"),
            (
                "docs/plugin-guide/30-antipatterns.md#재귀-삭제",
                "docs/plugin-guide/30-antipatterns.md",
            ),
            (
                "docs/plugin-guide/24-check-plugins.md",
                "docs/plugin-guide/24-check-plugins.md",
            ),
            ("10-manifest.md", "10-manifest.md"),
        ] {
            assert_eq!(doc_anchor(ko, Lang::En), en, "{ko}");
            assert_eq!(doc_anchor(ko, Lang::Ko), ko);
        }
    }

    /// **`#[cfg(test)]` 은 항목만 뺀다** — 시험 모듈(파일 · 인라인) · 시험용 함수 · 상수 · `use` · `impl` 은 그 자리만
    /// 빠지고 앞뒤 운영 코드는 남는다. 필드 · 변형 · 갈래 · 문장 · 구조체 리터럴의 칸에 붙으면 멈춘다 — 끝을 가르지
    /// 못해 뒤의 운영 코드(숨은 한국어만 문구 · 앵커)까지 시험 밖으로 지우지 않게.
    #[test]
    fn without_tests_drops_items_only_and_stops_elsewhere() {
        let src = r#"
            fn keep_a() {}
            #[cfg(test)]
            mod tests;
            #[cfg(test)]
            #[allow(dead_code)]
            pub(crate) fn only_in_tests() -> u8 { let _ = "가"; 1 }
            #[cfg(test)]
            mod inline { fn t() { let _ = "나"; } }
            #[cfg(test)]
            const X: [u8; 2] = [1, 2];
            #[cfg(test)]
            use std::fmt;
            #[cfg(test)]
            impl Probe { fn x() {} }
            fn keep_b() { let _ = "다"; }
        "#;
        let (t, mods) = without_tests(lex(src));
        assert_eq!(mods, ["tests"]);
        assert_eq!(
            t,
            lex(r#"fn keep_a() {} fn keep_b() { let _ = "다"; }"#),
            "운영 코드만 남아야 한다"
        );
        for bad in [
            "struct ProbeHolder { #[cfg(test)] seen: u8, n: u8 } fn probe_hidden() {}",
            "struct ProbeHolder { #[cfg(test)] pub seen: u8 } fn probe_hidden() {}",
            "enum E { #[cfg(test)] A, B } fn probe_hidden() {}",
            "fn f(x: u8) { match x { #[cfg(test)] 0 => {} _ => {} } } fn probe_hidden() {}",
            "fn f() { #[cfg(test)] let a = 1; } fn probe_hidden() {}",
            "fn f() -> S { S { #[cfg(test)] a: 1, b: 2 } } fn probe_hidden() {}",
        ] {
            let r = std::panic::catch_unwind(|| without_tests(lex(bad)));
            assert!(r.is_err(), "멈추지 않았다: {bad}");
        }
    }

    /// 파일마다 **영어 짝 없는 한글 리터럴**의 수 — 지금 수와 같아야 한다. 여기 없는 파일은 0 이다.
    ///
    /// `plugin lint` 화면에 실리는 문구(lint.rs · validate.rs · 카탈로그의 실리는 칸 · 형태가 깨진 매니페스트의
    /// 역직렬화 문구)는 두 말이다. lint.rs 의 둘은 영어 화면에 나오지 않는 것이다 — [`doc_anchor`] 가 옮기는 글자
    /// `"설계-"` 와, `from_schema` 가 `with_tail` 로 붙이는 꼬리의 한국어(영어 꼬리와 함께 붙는다 · 짝 꼴로 읽지
    /// 않는다). 나머지 파일은 다른 화면 · 도구의 문구로(catalog.rs 는 생성 문서 · 다른 화면만 쓰는 칸), 늘지 않게만
    /// 묶는다.
    const KOREAN_ONLY: [(&str, usize); 5] = [
        ("artifact.rs", 29),
        ("catalog.rs", 29),
        ("cmdline.rs", 1),
        ("generate.rs", 198),
        ("lint.rs", 2),
    ];

    /// **영어 짝 없는 한글 리터럴이 늘지 않는다.** 이 크레이트의 원문(시험 · 주석 밖) 전부에서 한글이 든 문자열
    /// 리터럴(이스케이프를 푼 글)을 파일마다 센다. 빼는 것은 셋 — 두 말 짝의 한국어 자리(`Text::new` ·
    /// `StaticText::new` 의 첫 인자, 둘째가 영어인 `lang.t` · `lang.pick` · `Lang::pick` · `i18n::t` 의 한국어 인자)와
    /// 근거 앵커(영어 화면은 [`doc_anchor`] 가 옮긴다)뿐이다. 그래서 부르는 꼴 · 감싼 함수 · 생성자 · `Text` 를
    /// 거치지 않는 `String` 과 무관하게 영어 화면에 한국어로 나올 글이 늘면 실패한다. 두 말 타입의 영어 칸은 없을 수
    /// 없고(`Option` 이 아니다), 한국어만 짓는 생성자(`ko_only`)가 없다.
    #[test]
    fn korean_only_texts_do_not_grow() {
        let (sources, test_mods) = crate_sources();
        assert!(
            test_mods.contains("lint/tests") && !sources.contains_key("lint/tests.rs"),
            "시험 모듈을 가르지 못했다: {test_mods:?}"
        );
        assert!(sources.contains_key("lint.rs") && sources.contains_key("i18n.rs"));
        let anchors = anchors(&sources);
        let mut got: BTreeMap<&str, usize> = BTreeMap::new();
        for (file, t) in &sources {
            let mut paired = BTreeSet::new();
            for (ko, en, form) in pairs(file, t) {
                if form == "Text::new" || english(t, en).is_ok() {
                    paired.extend(ko);
                }
            }
            let anchored = anchors.at.get(file);
            let n = strs(t, 0..t.len())
                .filter(|(k, s)| {
                    has_hangul(s) && !paired.contains(k) && !anchored.is_some_and(|a| a.contains(k))
                })
                .count();
            if n > 0 {
                got.insert(file.as_str(), n);
            }
        }

        // **영어는 없을 수 없다** — 두 말 타입의 칸 `en` 이 `Option` 이 아니고, 한국어만 짓는 생성자가 없다.
        let i18n = &sources["i18n.rs"];
        for (ty, want) in [
            ("Text", vec![id("en"), p(':'), id("String")]),
            (
                "StaticText",
                vec![id("en"), p(':'), p('&'), p('\''), id("static"), id("str")],
            ),
        ] {
            let head = (0..i18n.len())
                .find(|&k| i18n[k..].starts_with(&[id("struct"), id(ty), p('{')]))
                .unwrap_or_else(|| panic!("i18n.rs 에 struct {ty} 가 없다"));
            let body = &i18n[head + 2..after_group(i18n, head + 2)];
            assert!(
                body.windows(want.len()).any(|w| w == want.as_slice())
                    && !body.contains(&id("Option")),
                "{ty} 의 영어 칸이 비어 있을 수 있다 — en 은 {want:?} 여야 한다: {body:?}"
            );
        }
        for (file, t) in &sources {
            assert!(
                !funcs(t).iter().any(|f| f.name == "ko_only"),
                "{file}: 한국어만 짓는 ko_only 가 돌아왔다 — 두 말은 Text::new(한국어, 영어) 로 짓는다"
            );
        }

        let want: BTreeMap<&str, usize> = KOREAN_ONLY.into_iter().collect();
        if got != want {
            let files: BTreeSet<&str> = got.keys().chain(want.keys()).copied().collect();
            let diff: Vec<String> = files
                .into_iter()
                .filter_map(|f| {
                    let (g, w) = (got.get(f).copied().unwrap_or(0), want.get(f).copied().unwrap_or(0));
                    match g.cmp(&w) {
                        std::cmp::Ordering::Greater => Some(format!(
                            "{f}: {g} (기대 {w}) — 늘었다. 새 문구는 Text::new(한국어, 영어) 로 두 말을 함께 짓는다"
                        )),
                        std::cmp::Ordering::Less => Some(format!(
                            "{f}: {g} (기대 {w}) — 줄었다. 이 기대값(KOREAN_ONLY)을 {g} 로 내린다"
                        )),
                        std::cmp::Ordering::Equal => None,
                    }
                })
                .collect();
            panic!(
                "영어 짝 없는 한글 리터럴의 파일별 수가 다르다.\n{}\n지금 수: {got:?}",
                diff.join("\n")
            );
        }
    }

    /// **두 말 문구의 영어 자리가 영어다** — 이 크레이트의 원문에서 `Text::new(한국어, 영어)` ·
    /// `StaticText::new(한국어, 영어)` 마다 둘째 인자 안의 문자열 리터럴 모두(`format!` 의 인자까지 · 이스케이프를
    /// 푼 글)에 한글이 없고, 자리 표시를 뗀 글에 ASCII 글자가 있다(빈 영어 · 리터럴 없는 영어는 실패).
    /// `….with_tail(한국어, 영어)` 의 둘째 인자(영어 꼬리)도 같은 판정이다. 두 언어에 같은 글(`Text::same`)의
    /// 인자에는 한글 리터럴이 없다 — 말이 아닌 값만 둔다. 셋 다 그 자리에서 부른다 — 원문의
    /// `Text::new` · `StaticText::new` · `Text::same` 낱말 수가 부르는 자리 수와 같고(함수 포인터 · 이름만 넘기기
    /// 없음), 별칭(`Text as` · `type … = Text;`)과 `<Text>::` 꼴이 없다.
    #[test]
    fn english_halves_of_two_language_texts_have_no_hangul() {
        let (sources, _) = crate_sources();
        let (mut checked, mut same, mut tails) = (0usize, 0usize, 0usize);
        for (file, t) in &sources {
            let sites = text_new_sites(file, t);
            let words: usize = TWO_LANGUAGE_TYPES
                .iter()
                .map(|ty| {
                    (0..t.len())
                        .filter(|&k| t[k..].starts_with(&[id(ty), p(':'), p(':'), id("new")]))
                        .count()
                })
                .sum();
            let selfs = sites.iter().filter(|&&o| t[o - 4] == id("Self")).count();
            assert_eq!(
                words + selfs,
                sites.len(),
                "{file}: Text::new · StaticText::new 를 부르지 않고 쓰는 자리가 있다(함수 포인터 · 이름만 넘기기) — \
                 두 말을 그 자리에서 Text::new(한국어, 영어) 로 짓는다"
            );
            let same_sites = call_sites(t, &["Text", "same"]);
            let same_words = (0..t.len())
                .filter(|&k| t[k..].starts_with(&[id("Text"), p(':'), p(':'), id("same")]))
                .count();
            assert_eq!(
                same_words,
                same_sites.len(),
                "{file}: Text::same 을 부르지 않고 쓰는 자리가 있다(함수 포인터 · 이름만 넘기기)"
            );
            for open in same_sites {
                if let Some((_, s)) =
                    strs(t, open..after_group(t, open)).find(|(_, s)| has_hangul(s))
                {
                    panic!("{file}: Text::same 에 한글 문구 {s:?} — 두 말은 Text::new(한국어, 영어) 로 짓는다");
                }
                same += 1;
            }
            for ty in TWO_LANGUAGE_TYPES {
                for k in 0..t.len() {
                    let alias = t[k..].starts_with(&[id(ty), id("as")])
                        || t[k..].starts_with(&[p('='), id(ty), p(';')])
                        || t[k..].starts_with(&[p('<'), id(ty), p('>'), p(':'), p(':')]);
                    assert!(
                        !alias,
                        "{file}: {ty} 의 별칭 · <{ty}>:: 꼴 — 이 시험이 그 자리를 찾지 못한다"
                    );
                }
            }
            for open in sites {
                let args = arg_ranges(t, open);
                assert_eq!(args.len(), 2, "{file}: 두 말의 인자: {args:?}");
                if let Err(why) = english(t, args[1].clone()) {
                    panic!("{file}: 두 말의 영어 자리가 영어가 아니다 — {why}");
                }
                checked += 1;
            }
            for open in with_tail_sites(t) {
                let args = arg_ranges(t, open);
                assert_eq!(args.len(), 2, "{file}: with_tail 의 인자: {args:?}");
                if let Err(why) = english(t, args[1].clone()) {
                    panic!("{file}: with_tail 의 영어 꼬리가 영어가 아니다 — {why}");
                }
                tails += 1;
            }
        }
        assert!(
            checked >= 150 && same >= 10 && tails >= 1,
            "Text::new · StaticText::new 를 {checked} 곳 · Text::same 을 {same} 곳 · with_tail 을 \
             {tails} 곳만 찾았다 — 판정이 공허하다"
        );
    }

    /// `….with_tail(ko, en)` 을 부르는 자리마다 여는 괄호의 자리 — 정의(`fn with_tail(`)는 빼고 메서드 부름만.
    fn with_tail_sites(t: &[Tok]) -> Vec<usize> {
        (0..t.len().saturating_sub(2))
            .filter(|&k| t[k..].starts_with(&[p('.'), id("with_tail"), p('(')]))
            .map(|k| k + 2)
            .collect()
    }

    /// 저장소의 매니페스트 — 룰 · 시험 픽스처 · 하네스 · 가이드 예제. 형태가 깨진 것(일부러 틀린 답안)은 뺀다.
    fn repo_manifests() -> Vec<(std::path::PathBuf, PluginManifest)> {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            let Ok(rd) = std::fs::read_dir(dir) else {
                return;
            };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with("plugin.yaml"))
                {
                    out.push(p);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut files = Vec::new();
        for d in [
            "plugins",
            "docs/plugin-guide/examples",
            "testbed/ai-exam",
            "testbed/fixtures",
            "testbed/demo",
            "testbed/harness/guest",
            "testbed/harness/linux",
        ] {
            walk(&root.join(d), &mut files);
        }
        files
            .into_iter()
            .filter_map(|p| {
                let text = std::fs::read_to_string(&p).ok()?;
                let m = serde_yaml_ng::from_str(&text).ok()?;
                Some((p, m))
            })
            .collect()
    }

    /// **저장소의 모든 매니페스트에서 영어 화면에 한글이 없다** — lint · validate 의 문제마다 영어 글 전체(문구 ·
    /// *쓸 수 있는 것* · 근거)를 본다. `Display` 가 한국어 화면 그대로인지도 함께 단정한다.
    #[test]
    fn display_is_the_korean_screen_for_every_manifest() {
        let manifests = repo_manifests();
        assert!(manifests.len() >= 80, "매니페스트 {}개", manifests.len());
        let (mut issues, mut anchored, mut korean) = (0usize, 0usize, 0usize);
        let mut english = |ko: String, en: String, doc: Option<&str>, p: &Path| {
            issues += 1;
            anchored += usize::from(doc.is_some());
            korean += usize::from(has_hangul(&ko));
            assert!(!has_hangul(&en), "{}: 영어 화면에 한글 — {en}", p.display());
        };
        for (p, m) in &manifests {
            for i in lint(m) {
                // `Display` 는 지금 `render(Ko)` 를 부르므로 이 단정은 정의로 참이다 — `Display` 를 다른 글로 바꾸는
                // 변경을 막는 못이다(시험 · xtask 가 `Display` 를 한국어 화면의 글로 읽는다).
                assert_eq!(i.to_string(), i.render(Lang::Ko), "{}", p.display());
                english(i.render(Lang::Ko), i.render(Lang::En), i.doc, p);
            }
            for i in crate::validate(m) {
                assert_eq!(i.to_string(), i.render(Lang::Ko), "{}", p.display());
                english(i.render(Lang::Ko), i.render(Lang::En), i.doc, p);
            }
        }
        // 판정이 공허하지 않게 — 문제가 있고, 근거가 있고, 그 한국어에는 한글이 있다.
        assert!(
            issues > 0 && anchored > 0 && korean == issues,
            "문제 {issues} · 근거 {anchored} · 한국어에 한글 {korean}"
        );
    }

    /// **`lint()` 는 돌려주기 바로 앞에서 영어 화면 감시를 부른다** — 원문(시험 항목을 뺀 낱말)의 `lint()` 본문이
    /// `english_screen_guard(m, &out); out` 으로 끝난다. 모든 검사가 문제를 더한 뒤라 감시가 그 전부를 본다. 이 부름이
    /// 빠지면 단위 시험의 `lint()` 가 영어 화면을 보지 않는데, 감시는 한글이 없을 때 말이 없으므로 다른 시험은 모두
    /// 그대로 통과한다 — 그래서 원문으로 본다. 감시가 한글을 실제로 잡는지는 `english_screen_guard_tests` 가 본다.
    #[test]
    fn lint_hands_every_issue_to_the_english_screen_guard() {
        let (sources, _) = crate_sources();
        let t = &sources["lint.rs"];
        let found: Vec<Func> = funcs(t)
            .into_iter()
            .filter(|f| f.name == "lint" && f.owner.is_none())
            .collect();
        assert_eq!(found.len(), 1, "lint.rs 의 fn lint 를 하나로 찾지 못했다");
        let body = &t[found[0].body.clone()];
        let tail = [
            id("english_screen_guard"),
            p('('),
            id("m"),
            p(','),
            p('&'),
            id("out"),
            p(')'),
            p(';'),
            id("out"),
            p('}'),
        ];
        assert!(
            body.ends_with(&tail),
            "lint() 가 돌려주기 바로 앞에서 english_screen_guard(m, &out) 를 부르지 않는다 — 단위 시험의 lint() 가 \
             영어 화면을 보지 않게 된다: …{:?}",
            &body[body.len().saturating_sub(tail.len())..]
        );
    }
}

/// **영어 화면 감시 자체** — 영어 글에 매니페스트에 없는 한글이 있으면 멈추고, 매니페스트에 적힌 값(작성자의
/// 글)을 되풀이한 한글은 통과시킨다. 감시가 비거나 늘 통과하면 단위 시험의 `lint()` 가 영어 화면을 보는 판정이
/// 조용히 꺼진다.
mod english_screen_guard_tests {
    use super::super::{english_screen_guard, LintIssue, Severity};
    use crate::i18n::Text;
    use crate::manifest::PluginManifest;

    /// 작성자의 글에 한글이 있는 매니페스트 — 표시명과 규칙 id `감시규칙`.
    fn manifest() -> PluginManifest {
        let y = r#"
schema_version: 1
id: guard
version: 1.0.0
min_core: '1.0.0'
platforms: [windows]
name: { ko: '감시 시험', en: 'guard' }
scan_roots: ['C:\remedy-lab\fixtures']
subjects: [file]
detect:
  - id: 감시규칙
    subject: file
    where:
      - { field: path, op: ends_with, value: '\main.js' }
verdict: { require: '감시규칙' }
"#;
        serde_yaml_ng::from_str(y).unwrap_or_else(|e| panic!("{e}\n{y}"))
    }

    /// 영어 문구 · 영어 *쓸 수 있는 것* 을 받은 문제 — 한국어 짝과 근거 앵커는 한국어 그대로다.
    fn issue(en: &str, valid_en: &str) -> LintIssue {
        LintIssue {
            severity: Severity::Error,
            at: "detect[0]".into(),
            message: Text::new("한국어 문구", en),
            valid: Some(Text::new("한국어로 쓸 수 있는 것", valid_en)),
            doc: Some("설계-02 §3"),
        }
    }

    #[test]
    #[should_panic(expected = "영어 plugin lint 화면에 한글 '예약' 이 있다")]
    fn hangul_in_the_english_message_stops_the_guard() {
        english_screen_guard(
            &manifest(),
            &[issue(
                "'persistence' (예약 작업) is a fixed-place subject",
                "Delete this line",
            )],
        );
    }

    #[test]
    #[should_panic(expected = "영어 plugin lint 화면에 한글 '고정' 이 있다")]
    fn hangul_in_the_english_options_stops_the_guard() {
        english_screen_guard(
            &manifest(),
            &[issue("Points to a detect rule that does not exist", "고정")],
        );
    }

    #[test]
    fn hangul_the_manifest_holds_passes() {
        // 규칙 id 와 표시명은 작성자의 글이다 — 문구가 되풀이해도 제품이 지은 한글이 아니다. 한국어 근거 앵커는 영어
        // 화면에서 옮겨진다(design-02).
        english_screen_guard(
            &manifest(),
            &[issue(
                "Refers to a detect rule that does not exist: '감시규칙'",
                "'감시 시험'",
            )],
        );
    }
}

/// **다른 시험이 밟지 않던 갈래** — 실제 매니페스트로 나오는데 어느 시험도 그 문제를 그리지 않던 lint · validate
/// 문구마다 `lint()` 를 불러 그 문제가 나옴을 단정한다. 시험 빌드의 `lint()` 는 모든 문제의 영어 화면을 함께 보므로
/// (`english_screen_guard`) 이 갈래의 영어 문구에 한국어만 칸을 끼우는 회귀도 여기서 멈춘다.
mod guarded_branch_tests {
    use super::super::{lint, Severity};
    use crate::manifest::PluginManifest;

    /// 통과하는 윈도우 치료 룰(`tests/lint.rs` 의 BASE 와 같은 모양) — 각 사례는 여기서 한 곳만 비튼다.
    const BASE: &str = r#"
schema_version: 1
id: branch-base
version: 1.0.0
min_core: '1.0.0'
platforms: [windows]
name: { ko: '시험', en: 'branch base' }
scan_roots: ['C:\remedy-lab\fixtures', '%SystemRoot%\System32\Tasks']
subjects: [persistence, file]
detect:
  - id: task
    subject: persistence
    where:
      all:
        - { field: command, op: contains, value: '\remedy-lab\fixtures\' }
    capture:
      payload_dir: 'command | dirname'
  - id: payload
    subject: file
    from: '${task.payload_dir}'
    where:
      - { field: path, op: ends_with, value: '\main.js' }
verdict: { require: 'task and payload' }
"#;

    /// 네트워크 점검 룰의 온전한 모양(`tests/lint.rs` 의 NETWORK).
    const NETWORK: &str = r#"
schema_version: 1
id: branch-network
version: 1.0.0
min_core: '1.4.0'
platforms: [windows, linux]
name: { ko: '원격 점검', en: 'remote check' }
kind: check
network: url
scan_roots: []
subjects: []
detect: []
"#;

    /// 데이터 룰의 온전한 모양(`tests/lint.rs` 의 DATA) — `added` 를 함께 적을 수 있게 코어 1.25.0.
    const DATA: &str = r#"
schema_version: 1
id: branch-data
version: 1.0.0
min_core: '1.25.0'
platforms: [windows, linux]
name: { ko: '기준', en: 'criteria' }
kind: data
scan_roots: []
subjects: []
detect: []
"#;

    /// 한국어 화면의 (심각도, 자리, 문구, *쓸 수 있는 것*).
    fn found(yaml: &str) -> Vec<(Severity, String, String, String)> {
        let m: PluginManifest =
            serde_yaml_ng::from_str(yaml).unwrap_or_else(|e| panic!("{e}\n{yaml}"));
        lint(&m)
            .into_iter()
            .map(|i| {
                let valid = i
                    .valid
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default();
                (i.severity, i.at, i.message.to_string(), valid)
            })
            .collect()
    }

    /// 그 자리 · 그 심각도에서 문구에 `says` 가 든 문제의 *쓸 수 있는 것* — 그런 문제가 없으면 실패한다.
    fn one(yaml: &str, severity: Severity, at: &str, says: &str) -> String {
        let got = found(yaml);
        got.iter()
            .find(|(s, a, msg, _)| *s == severity && a == at && msg.contains(says))
            .map(|(_, _, _, valid)| valid.clone())
            .unwrap_or_else(|| panic!("{at} 에 '{says}' 가 없다: {got:#?}"))
    }

    #[test]
    fn the_three_bases_are_clean() {
        for y in [BASE, NETWORK, DATA] {
            let got = found(y);
            assert!(got.is_empty(), "{got:#?}");
        }
    }

    #[test]
    fn a_capture_this_rule_does_not_have_lists_its_captures_or_says_there_are_none() {
        // capture 가 없는 규칙 — 쓸 수 있는 것이 없다고 말한다.
        let none = BASE.replace("value: '\\main.js'", "value: '${nope}'");
        let v = one(
            &none,
            Severity::Error,
            "detect[1].where[0].value",
            "이 규칙의 capture 가 아니다",
        );
        assert_eq!(v, "(이 규칙에는 capture 가 없다)");
        // capture 가 있는 규칙 — 그 이름들을 준다.
        let some = BASE.replace("value: '\\remedy-lab\\fixtures\\'", "value: '${nope}'");
        let v = one(
            &some,
            Severity::Error,
            "detect[0].where.all[0].value",
            "이 규칙의 capture 가 아니다",
        );
        assert_eq!(v, "payload_dir");
    }

    #[test]
    fn a_reference_into_a_rule_without_captures_says_it_has_none() {
        let y = BASE.replace("value: '\\remedy-lab\\fixtures\\'", "value: '${payload.x}'");
        let v = one(
            &y,
            Severity::Error,
            "detect[0].where.all[0].value",
            "규칙 'payload' 에 capture 'x' 가 없다",
        );
        assert_eq!(v, "(규칙 'payload' 에는 capture 가 없다)");
    }

    #[test]
    fn a_windows_field_without_windows_in_platforms_is_an_error() {
        let y = BASE
            .replace("platforms: [windows]", "platforms: [linux]")
            .replace(
                "field: command, op: contains",
                "field: win.task.run_level, op: contains",
            );
        let v = one(
            &y,
            Severity::Error,
            "detect[0].where.all[0].field",
            "Windows 고유 필드인데",
        );
        assert_eq!(v, "platforms: [windows]");
    }

    #[test]
    fn a_registry_path_in_text_config_dirs_is_an_error() {
        let y = BASE
            .replace(
                "subjects: [persistence, file]",
                "subjects: [persistence, file, text_config]",
            )
            .replace(
                "detect:",
                "text_config_dirs: ['HKLM\\SOFTWARE\\Vendor']\ndetect:",
            );
        let v = one(
            &y,
            Severity::Error,
            "text_config_dirs[0]",
            "레지스트리 경로다",
        );
        assert_eq!(v, "파일 디렉터리를 적을 것");
    }

    #[test]
    fn edit_on_a_subject_with_its_own_remove_points_to_remove() {
        // 바로가기 · structured_config 밖의 subject — `remove` 가 그 subject 에 맞는 Op 을 고른다고 말한다.
        let y = format!(
            "{BASE}remediate:\n  edit:\n    - {{ ref: task, op: strip, value: '${{task.payload_dir}}' }}\n"
        );
        one(
            &y,
            Severity::Error,
            "remediate.edit[0].ref",
            "그 subject 는 `remove` 가 맞는 Op 을 고른다",
        );
    }

    #[test]
    fn a_schema_version_this_core_does_not_know_is_an_error() {
        let y = BASE.replace("schema_version: 1", "schema_version: 2");
        let v = one(
            &y,
            Severity::Error,
            "schema_version",
            "schema_version 1 만 이해한다 (선언: 2)",
        );
        assert_eq!(v, "1");
    }

    #[test]
    fn the_companion_program_name_is_not_a_rule_id() {
        let y = BASE.replace("id: branch-base", "id: remedy-net");
        one(&y, Severity::Error, "id", "동반 프로그램의 이름이다");
    }

    #[test]
    fn an_empty_scan_roots_is_an_error() {
        let y = BASE.replace(
            "scan_roots: ['C:\\remedy-lab\\fixtures', '%SystemRoot%\\System32\\Tasks']",
            "scan_roots: []",
        );
        one(&y, Severity::Error, "scan_roots", "읽기 권한 상한이므로");
    }

    #[test]
    fn a_signed_malware_entry_without_subject_or_thumbprint_is_an_error() {
        let y = BASE.replace("detect:", "signed_malware:\n  - {}\ndetect:");
        let v = one(
            &y,
            Severity::Error,
            "signed_malware[0]",
            "포괄적 무시가 된다",
        );
        assert_eq!(v, "subject: '<서명 주체>' 또는 thumbprint: '<지문>'");
    }

    #[test]
    fn added_on_a_data_rule_is_an_error() {
        let y = DATA.replace("kind: data", "kind: data\nadded: '2026-11-19'");
        one(&y, Severity::Error, "added", "데이터 룰에는 적지 않는다");
    }

    #[test]
    fn a_network_check_with_remediate_is_an_error() {
        let y = format!("{NETWORK}remediate: {{ remove: [] }}\n");
        one(
            &y,
            Severity::Error,
            "remediate",
            "네트워크 점검 룰은 치료하지 않는다",
        );
    }

    #[test]
    fn a_min_core_above_this_core_is_an_error_that_says_what_to_run() {
        let y = BASE.replace("min_core: '1.0.0'", "min_core: '9.0.0'");
        let v = one(
            &y,
            Severity::Error,
            "min_core",
            "코어 9.0.0 이상을 요구하는데",
        );
        assert!(
            v.contains("받은 룰이면 같은 릴리스의 remedy 로 돌린다"),
            "{v}"
        );
    }

    #[test]
    fn a_lone_condition_that_restates_from_warns() {
        let y = BASE.replace(
            "{ field: path, op: ends_with, value: '\\main.js' }",
            "{ field: path, op: starts_with, value: '${task.payload_dir}' }",
        );
        one(
            &y,
            Severity::Warning,
            "detect[1].where",
            "그것은 `from` 이 이미 정한 범위다",
        );
    }

    #[test]
    fn a_rule_whose_subject_is_not_declared_says_subjects_is_empty() {
        let y = BASE.replace("subjects: [persistence, file]", "subjects: []");
        let v = one(
            &y,
            Severity::Error,
            "detect[0].subject",
            "최상위 subjects 에 선언해야 한다",
        );
        assert_eq!(v, "(subjects 가 비어 있다)");
    }

    #[test]
    fn no_detect_rules_and_an_empty_verdict_are_errors() {
        let y = r#"
schema_version: 1
id: branch-empty
version: 1.0.0
min_core: '1.0.0'
platforms: [windows]
name: { ko: '시험', en: 'empty' }
scan_roots: ['C:\remedy-lab\fixtures']
subjects: [file]
detect: []
verdict: { require: '' }
"#;
        one(y, Severity::Error, "detect", "규칙이 하나도 없다");
        let v = one(y, Severity::Error, "verdict.require", "비어 있다");
        assert_eq!(v, "(규칙이 없다)");
    }
}
