//! 지은 `remedy-net` 을 띄워 종료 코드와 화면을 잰다 — 무인 배포가 읽는 것이 이 둘이다.
//!
//! 언어는 `REMEDY_LANG` 으로, 기호는 `REMEDY_ASCII=0`(UTF-8)으로 고정한다. 시험하는 기계의 로케일
//! (Windows 는 사용자 로케일 · 리눅스는 `LANG` — 비어 있으면 ASCII 로 접힌다)에 따라 답이 달라지면 같은
//! 시험이 기계마다 다르게 돈다.
//!
//! 판정 기준은 데이터 룰에 있다(코어 1.12.0) — 띄우는 remedy-net 에 서명한 기준 폴더를 준다
//! (`support/criteria.rs`). 그 폴더가 없거나 맞지 않을 때의 화면 · 종료 코드도 여기서 잰다.

/// 서명한 기준 폴더를 보는 remedy-net.
#[path = "support/criteria.rs"]
mod criteria;

use std::process::{Command, Output};

fn run(lang: &str, args: &[&str]) -> Output {
    criteria::command()
        .args(args)
        .env("REMEDY_LANG", lang)
        .env("REMEDY_ASCII", "0")
        .output()
        .expect("remedy-net 을 띄우지 못했다")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn a_non_utf8_argument_is_a_usage_error_not_a_crash() {
    // `std::env::args()` 는 이 낱말에서 패닉하고 배포 빌드(`panic = "abort"`)는 그대로 죽었다 — 리눅스
    // 1.22.0 실측 SIGABRT · 종료 134. 본체와 같이 사용법 오류(4)로 끝난다.
    #[cfg(unix)]
    let bad = {
        use std::os::unix::ffi::OsStringExt;
        std::ffi::OsString::from_vec(b"a\xffb".to_vec())
    };
    #[cfg(windows)]
    let bad = {
        use std::os::windows::ffi::OsStringExt;
        std::ffi::OsString::from_wide(&[0x61, 0xD800, 0x62])
    };
    let o = criteria::command()
        .arg("url")
        .arg(bad)
        .env("REMEDY_LANG", "en")
        .output()
        .expect("remedy-net 을 띄우지 못했다");
    let err = stderr(&o);
    assert_eq!(o.status.code(), Some(4), "{err}");
    assert!(err.contains("UTF-8"), "{err}");
}

#[test]
fn help_is_the_default_and_ends_with_zero() {
    for args in [&[][..], &["--help"][..], &["-h"][..]] {
        let o = run("en", args);
        assert_eq!(o.status.code(), Some(0), "{args:?}");
        let out = stdout(&o);
        assert!(out.contains("companion module remedy-net"), "{out}");
        assert!(
            out.contains("Exit codes (the same table as remedy):"),
            "{out}"
        );
        // 본체가 이 프로그램을 띄우는 점검은 메뉴 묶음 이름(Remote checks) · README 와 같은 낱말로 부른다.
        assert!(
            out.contains("when a remote check is picked") && !out.contains("network check"),
            "{out}"
        );
    }
}

#[test]
fn help_speaks_korean_and_lists_the_contract() {
    let o = run("ko", &["--help"]);
    assert_eq!(o.status.code(), Some(0));
    let out = stdout(&o);
    for line in [
        "종료 코드 (본체 remedy 와 같은 표):",
        "  0  양호 · 도움말",
        "  2  취약",
        "  6  확인 필요",
        "  4  입력 오류 · 동의하지 않음",
        "  7  처리 실패",
    ] {
        assert!(out.contains(line), "도움말에 '{line}' 가 없다:\n{out}");
    }
}

#[test]
fn version_names_the_product_and_the_workspace_version() {
    let o = run("ko", &["--version"]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        stdout(&o).trim(),
        format!(
            "ESTsecurity 전용백신 {} (remedy-net)",
            env!("CARGO_PKG_VERSION")
        )
    );
}

#[test]
fn an_unknown_command_is_an_input_error() {
    // 없는 명령을 있는 척 0 으로 끝내지 않는다.
    let o = run("en", &["host", "/"]);
    assert_eq!(o.status.code(), Some(4));
    assert!(stdout(&o).is_empty());
    assert!(
        stderr(&o).contains("unknown command: host"),
        "{}",
        stderr(&o)
    );
}

#[test]
fn image_refuses_bad_input_before_the_terms_and_makes_no_folder() {
    let out = std::env::temp_dir().join(format!("remedy-net-cli-image-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let out_arg = out.to_string_lossy().into_owned();
    for args in [
        &["image"][..],
        &["image", "--runtime", "python", "a.tar"][..],
        &["image", "a.tar", "--consent", "maybe"][..],
    ] {
        let mut full: Vec<&str> = args.to_vec();
        full.extend(["--out-dir", &out_arg]);
        let o = run("ko", &full);
        assert_eq!(o.status.code(), Some(4), "{args:?}: {}", stderr(&o));
        assert!(!stdout(&o).contains("이용 조건"), "{args:?}");
        assert!(
            stderr(&o).contains("remedy-net image --help"),
            "{}",
            stderr(&o)
        );
    }
    assert!(!out.exists(), "입력 오류인데 결과 폴더가 생겼다");
}

#[test]
fn image_declined_terms_end_with_four_and_no_folder() {
    let out = std::env::temp_dir().join(format!("remedy-net-cli-decline-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let o = run(
        "ko",
        &[
            "image",
            "a.tar",
            "--consent",
            "n",
            "--out-dir",
            &out.to_string_lossy(),
        ],
    );
    assert_eq!(o.status.code(), Some(4), "{}", stderr(&o));
    let text = stdout(&o);
    assert!(text.contains("이용 조건"), "{text}");
    assert!(text.contains("점검을 취소했습니다."), "{text}");
    assert!(!out.exists(), "동의하지 않았는데 결과 폴더가 생겼다");
}

/// 화면을 **읽는 쪽이 이미 닫힌 파이프**에 써도 그 명령의 종료 코드로 끝난다(`remedy-net … | head`). 1.21.0
/// 까지는 `println!` 이 패닉해 SIGABRT(134)로 죽었다 — 종료 코드 표 밖이다.
#[test]
fn a_closed_screen_does_not_crash_the_program() {
    for args in [
        &["--version"][..],
        &["--help"][..],
        &["url", "--help"][..],
        &["kex", "--help"][..],
        &["image", "--help"][..],
    ] {
        let (reader, writer) = std::io::pipe().expect("파이프");
        drop(reader);
        let o = criteria::command()
            .args(args)
            .env("REMEDY_LANG", "en")
            .env("REMEDY_ASCII", "0")
            .stdout(writer)
            .output()
            .expect("remedy-net 을 띄우지 못했다");
        assert_eq!(o.status.code(), Some(0), "{args:?}: {}", stderr(&o));
        assert!(!stderr(&o).contains("panicked"), "{args:?}: {}", stderr(&o));
    }
}

#[test]
fn every_command_has_its_own_help() {
    for (cmd, line) in [
        ("url", "Usage: remedy-net url"),
        ("kex", "Usage: remedy-net kex"),
        ("image", "Usage: remedy-net image"),
        ("container", "Usage: remedy-net container"),
    ] {
        let o = run("en", &[cmd, "--help"]);
        assert_eq!(o.status.code(), Some(0), "{cmd}");
        assert!(stdout(&o).starts_with(line), "{cmd}: {}", stdout(&o));
        assert!(
            !stdout(&o).contains("Terms of use"),
            "{cmd} 도움말이 약관을 냈다"
        );
    }
}

#[test]
fn an_unknown_language_is_named_and_ignored() {
    let o = criteria::command()
        .args(["--lang", "kr", "--version"])
        .env("REMEDY_LANG", "en")
        .output()
        .expect("remedy-net 을 띄우지 못했다");
    assert_eq!(o.status.code(), Some(0));
    assert!(stderr(&o).contains("--lang 'kr'"), "{}", stderr(&o));
    assert!(stdout(&o).starts_with("ESTsecurity Dedicated Cleaner"));
}

#[test]
fn ascii_mode_folds_the_symbols() {
    let o = run("en", &["--ascii", "--help"]);
    assert_eq!(o.status.code(), Some(0));
    let out = stdout(&o);
    assert!(out.is_ascii(), "ASCII 가 아닌 글자가 남았다:\n{out}");
    assert!(out.contains("  0  clear | help"), "{out}");
}

/// 기준 폴더가 없거나 서명이 맞지 않으면 **점검하지 않는다** — 종료 4, 약관도 묻지 않고 결과 폴더도 없다
/// (코어 1.12.0). 바꿔치기한 기준으로 취약한 것을 양호로 내는 길을 닫는다.
#[test]
fn without_good_criteria_nothing_is_checked() {
    use std::path::{Path, PathBuf};
    let good = criteria::signed();
    let tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("remedy-net-bad-criteria-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let copy = |to: &Path| {
        std::fs::create_dir_all(to).expect("폴더");
        for f in ["url.json", "baseline.json", "apache.json"] {
            std::fs::copy(good.dir.join(f), to.join(f)).expect(f);
        }
    };
    let unsigned = tmp.join("unsigned");
    copy(&unsigned);
    let other_key = tmp.join("other-key");
    copy(&other_key);
    criteria::sign(
        &other_key,
        &minisign::KeyPair::generate_unencrypted_keypair().expect("키쌍"),
        "remedy-net-criteria",
    );
    let other_rule = tmp.join("other-rule");
    copy(&other_rule);
    let kp = minisign::KeyPair::generate_unencrypted_keypair().expect("키쌍");
    criteria::sign(&other_rule, &kp, "php2shell-url-check");
    let changed = tmp.join("changed");
    copy(&changed);
    criteria::sign(&changed, &kp, "remedy-net-criteria");
    std::fs::write(changed.join("url.json"), "{}").expect("바꿈");

    let out = tmp.join("out");
    let image = good.dir.join("url.json");
    let commands: [Vec<String>; 3] = [
        vec!["url".into(), "--url".into(), "http://127.0.0.1:9/".into()],
        vec!["image".into(), image.display().to_string()],
        vec!["container".into(), "0123456789ab".into()],
    ];
    let cases: [(&str, PathBuf, Option<&str>, &str); 6] = [
        (
            "폴더 없음",
            tmp.join("missing"),
            Some(&good.anchor),
            "찾지 못해",
        ),
        ("서명 없음", unsigned, Some(&good.anchor), "서명이 없어"),
        ("다른 키", other_key, Some(&good.anchor), "서명한 것과 달라"),
        (
            "다른 룰의 서명",
            other_rule,
            Some(&criteria::anchor(&kp)),
            "기준의 것이 아니어서",
        ),
        (
            "바뀐 파일",
            changed,
            Some(&criteria::anchor(&kp)),
            "서명한 것과 달라",
        ),
        ("키 없음", good.dir.clone(), None, "확인할 수 없어"),
    ];
    for (name, dir, anchor, says) in &cases {
        for args in &commands {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_remedy-net"));
            cmd.args(args)
                .args(["--consent", "y", "--out-dir"])
                .arg(&out)
                .env("REMEDY_LANG", "ko")
                .env("REMEDY_ASCII", "0")
                .env("REMEDY_NET_CRITERIA", dir)
                .env_remove("REMEDY_NET_ANCHOR");
            if let Some(a) = anchor {
                cmd.env("REMEDY_NET_ANCHOR", a);
            }
            let o = cmd.output().expect("remedy-net 을 띄우지 못했다");
            let what = format!("{name} · {}", args[0]);
            assert_eq!(o.status.code(), Some(4), "{what}: {}", stderr(&o));
            assert!(stderr(&o).contains(says), "{what}: {}", stderr(&o));
            assert!(stderr(&o).contains("점검하지 않았습니다"), "{what}");
            assert!(!stdout(&o).contains("이용 조건"), "{what}: 약관을 물었다");
            assert!(!out.exists(), "{what}: 결과 폴더가 생겼다");
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

/// 서명은 맞지만 이 프로그램이 기준 파일을 읽지 못한 사유는 **화면 언어로** 나온다 — 영어 화면에 한글이 없고,
/// 한국어 화면은 전과 같은 사유 글을 싣는다. 종료 4 · 약관 없음 · 결과 폴더 없음은 두 언어가 같다.
#[test]
fn an_unreadable_criteria_file_is_refused_in_the_screen_language() {
    use serde_json::{json, Value};
    use std::path::PathBuf;
    let good = criteria::signed();
    let tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "remedy-net-unreadable-criteria-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    let kp = minisign::KeyPair::generate_unencrypted_keypair().expect("키쌍");
    // 고정 사본 셋에서 한 파일의 한 칸을 바꿔(값이 없으면 그 파일을 빼고) 서명한 기준 폴더.
    let edited = |name: &str, file: &str, change: Option<(&str, Value)>| -> PathBuf {
        let dir = tmp.join(name);
        std::fs::create_dir_all(&dir).expect("폴더");
        for f in ["url.json", "baseline.json", "apache.json"] {
            let text = std::fs::read_to_string(good.dir.join(f)).expect(f);
            let text = match (&change, f == file) {
                (_, false) => text,
                (None, true) => continue,
                (Some((pointer, value)), true) => {
                    let mut v: Value = serde_json::from_str(&text).expect(f);
                    *v.pointer_mut(pointer).expect(pointer) = value.clone();
                    v.to_string()
                }
            };
            std::fs::write(dir.join(f), text).expect(f);
        }
        criteria::sign(&dir, &kp, "remedy-net-criteria");
        dir
    };
    let baseline = edited("baseline", "baseline.json", Some(("/revision", json!(0))));
    let apache = edited(
        "apache",
        "apache.json",
        Some(("/schema_version", json!(99))),
    );
    let url = edited("url", "url.json", Some(("/checked", json!("x"))));
    let unlisted = edited("unlisted", "apache.json", None);
    let out = tmp.join("out");
    let image = good.dir.join("url.json").display().to_string();
    let image_args = vec!["image".to_string(), image];
    let url_args = vec!["url".into(), "--url".into(), "http://127.0.0.1:9/".into()];
    let cases = [
        (
            &baseline,
            &image_args,
            "기준의 번호 · 버전 · 발행 시각이 없거나 꼴이 잘못됐다",
            "the criteria revision, version or issue time is missing or malformed",
        ),
        (
            &apache,
            &image_args,
            "지원하지 않는 기준 형식이다: 99",
            "unsupported criteria format: 99",
        ),
        (
            &apache,
            &url_args,
            "지원하지 않는 기준 형식이다: 99",
            "unsupported criteria format: 99",
        ),
        (
            &url,
            &url_args,
            "확인 날짜의 꼴이 잘못됐다: x",
            "the checked date is malformed: x",
        ),
        (
            &unlisted,
            &image_args,
            "서명한 파일 목록에 없다 / not in the signed file list",
            "not in the signed file list",
        ),
    ];
    let anchor = criteria::anchor(&kp);
    for (dir, args, ko, en) in &cases {
        for (lang, head, why) in [
            ("ko", "읽지 못해 점검하지 않았습니다", ko),
            ("en", "cannot read the criteria file", en),
        ] {
            let o = Command::new(env!("CARGO_BIN_EXE_remedy-net"))
                .args(args.iter())
                .args(["--consent", "y", "--out-dir"])
                .arg(&out)
                .env("REMEDY_LANG", lang)
                .env("REMEDY_ASCII", "0")
                .env("REMEDY_NET_CRITERIA", dir)
                .env("REMEDY_NET_ANCHOR", &anchor)
                .output()
                .expect("remedy-net 을 띄우지 못했다");
            let (err, what) = (
                stderr(&o),
                format!("{} · {} · {lang}", dir.display(), args[0]),
            );
            assert_eq!(o.status.code(), Some(4), "{what}: {err}");
            assert!(err.contains(head) && err.contains(*why), "{what}: {err}");
            assert!(stdout(&o).is_empty(), "{what}: {}", stdout(&o));
            assert!(!out.exists(), "{what}: 결과 폴더가 생겼다");
            if lang == "en" {
                let hangul = |c: char| ('\u{AC00}'..='\u{D7A3}').contains(&c);
                assert!(!err.chars().any(hangul), "{what}: {err}");
            }
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

/// 서명한 기준 폴더가 있으면 도움말이 그 기준을 적는다 — url 은 PHP 와 Apache(코어 1.19.0) 의 같은 값을 쓰는 룰과
/// 확인 날짜, 이미지 · 컨테이너는 기준의 버전과 Apache 기준의 확인 날짜(코어 1.18.0).
#[test]
fn help_names_the_criteria_it_verified() {
    let url = stdout(&run("ko", &["url", "--help"]));
    for line in [
        "기준(PHP): php2shell-check-linux 0.6.0 와 같은 수정 버전 (2026-11-09 확인).",
        "기준(Apache): apache-http2-check-linux 0.1.1 와 같은 영향 범위 (2026-11-13 확인).",
    ] {
        assert!(url.contains(line), "{line}: {url}");
    }
    for cmd in ["image", "container"] {
        let h = stdout(&run("ko", &[cmd, "--help"]));
        assert!(
            h.contains(
                "기준: 2026-10-30.12 (2026-10-30 발행 · 만료 없음) · Apache 2026-11-13 확인."
            ),
            "{cmd}: {h}"
        );
    }
}

/// 로드 구성의 `DependentLoadFlags` — std 로만 PE 를 읽는다(본체의 `remedy-cli/tests/pe_flags.rs` 와 같은 칸).
#[cfg(all(windows, target_env = "msvc"))]
fn dependent_load_flags(exe: &str) -> u16 {
    let b = std::fs::read(exe).expect("실행 파일을 읽지 못했다");
    let u16_at = |o: usize| usize::from(u16::from_le_bytes([b[o], b[o + 1]]));
    let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().expect("4바이트")) as usize;
    let pe = u32_at(0x3C);
    assert_eq!(&b[pe..pe + 4], b"PE\0\0", "PE 머리가 아니다");
    let (sections, opt_size, opt) = (u16_at(pe + 6), u16_at(pe + 20), pe + 24);
    let plus = u16_at(opt) == 0x20B;
    // 데이터 디렉터리의 10번이 로드 구성이다.
    let rva = u32_at(opt + if plus { 112 } else { 96 } + 10 * 8);
    assert_ne!(rva, 0, "로드 구성이 없다");
    let off = (0..sections)
        .map(|i| opt + opt_size + 40 * i)
        .find_map(|s| {
            let (vs, va, raw, ptr) = (
                u32_at(s + 8),
                u32_at(s + 12),
                u32_at(s + 16),
                u32_at(s + 20),
            );
            (va..va + vs.max(raw))
                .contains(&rva)
                .then(|| rva - va + ptr)
        })
        .expect("로드 구성이 어느 구역에도 없다");
    let field = if plus { 0x4E } else { 0x36 };
    assert!(
        u32_at(off) >= field + 2,
        "로드 구성에 DependentLoadFlags 칸이 없다"
    );
    u16::from_le_bytes([b[off + field], b[off + field + 1]])
}

/// 지은 `remedy-net` 이 시작할 때 싣는 DLL 을 **System32 에서만** 찾도록 선언돼 있다(`build.rs`). 배포 산출물은
/// `cargo xtask pe-flags` 가 같은 칸을 본다.
#[cfg(all(windows, target_env = "msvc"))]
#[test]
fn dll_search_is_declared_system32_only() {
    let flags = dependent_load_flags(env!("CARGO_BIN_EXE_remedy-net"));
    assert_eq!(
        flags & 0x800,
        0x800,
        "DependentLoadFlags = {flags:#06x} — 0x800(System32 에서만)이 서야 한다"
    );
}
