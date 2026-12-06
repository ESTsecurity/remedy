//! `remedy-net kex` 의 명령줄 — 주소는 자리 인자로도 `--url` 로도(본체가 `--url` 로 넘긴다), 옵션은 앞뒤 어디에나.
//! 주소 자리에 대역(`10.0.0.0/24`)과 목록 파일(`@경로`)도 적는다(코어 1.34.0).
//!
//! 거절은 **연결 · 약관 · 결과 폴더보다 먼저** 한다 — 대역 · 목록 파일도 여기서 펼치고 누계를 검사한다. 거절
//! 문장은 주소를 되풀이하지 않는다(목록 파일은 줄 번호만).

use super::consent::Answer;
use super::input::Plan;
use crate::cmdline::{tokens, Arg};
use crate::output::{local_path, DEFAULT_OUT_DIR};
use remedy_sdk::i18n::Lang;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Options {
    /// 펼치고 검사를 마친 대상 — 점검까지 그대로 넘긴다(다시 풀지 않는다).
    pub(crate) plan: Plan,
    pub(crate) consent: Option<Answer>,
    pub(crate) out_dir: String,
    /// 점검할 주소를 명령줄이 아니라 **물어서** 받는다(`--ask`) — 본체의 메뉴가 띄울 때 쓴다.
    pub(crate) ask: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Parsed {
    Help,
    Run(Options),
}

/// `--cacert` 의 거절 — 본체는 사용자가 준 값을 kex 에도 넘기므로 여기서 까닭을 말한다(2026-12-05 카드).
pub(crate) fn cacert_refusal(lang: Lang) -> &'static str {
    lang.t(
        "kex 는 인증서를 받지도 검증하지도 않으므로 --cacert 를 쓸 수 없습니다 — 빼고 다시 실행하십시오.",
        "kex neither receives nor verifies certificates, so --cacert is not accepted — run again without it.",
    )
}

pub(crate) fn parse(args: &[String], lang: Lang) -> Result<Parsed, String> {
    let mut o = Options {
        plan: Plan::default(),
        consent: None,
        out_dir: DEFAULT_OUT_DIR.to_string(),
        ask: false,
    };
    let words = tokens(
        args,
        &["ask"],
        &["url", "consent", "out-dir", "cacert"],
        lang,
    )?;
    let mut raw: Vec<String> = Vec::new();
    for w in words {
        match w {
            Arg::Flag("help") => return Ok(Parsed::Help),
            Arg::Flag(_) => o.ask = true,
            Arg::Positional(a) | Arg::Value("url", a) => push(&mut raw, a, lang)?,
            Arg::Value("cacert", _) => return Err(cacert_refusal(lang).to_string()),
            Arg::Value("out-dir", v) => o.out_dir = local_path(v, lang)?,
            Arg::Value(_, v) => o.consent = Some(Answer::parse(&v, lang)?),
        }
    }
    if o.ask {
        // 묻기로 했으면 명령줄의 주소와 섞지 않는다 — 어느 쪽이 대상인지 한 가지로 남게.
        if !raw.is_empty() {
            return Err(lang
                .t(
                    "--ask 는 주소를 물어 받습니다 — 명령줄의 주소와 함께 쓸 수 없습니다.",
                    "--ask reads the addresses interactively — it cannot be combined with addresses on the command line.",
                )
                .to_string());
        }
        return Ok(Parsed::Run(o));
    }
    if raw.is_empty() {
        return Err(lang
            .t(
                "점검할 주소를 적으십시오 — remedy-net kex 주소 [주소 ...] [옵션]",
                "give the addresses to check — remedy-net kex ADDRESS [ADDRESS ...] [options]",
            )
            .to_string());
    }
    // 적은 차례로 펼치고 누계한다 — 상한을 넘는 첫 주소에서 거절하고, 큰 대역은 펼치지 않는다.
    for r in &raw {
        o.plan.add(r, lang).map_err(|why| why.into_owned())?;
    }
    Ok(Parsed::Run(o))
}

fn push(raw: &mut Vec<String>, value: String, lang: Lang) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(lang
            .t("주소는 비워 둘 수 없습니다.", "an address cannot be empty.")
            .to_string());
    }
    raw.push(value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Parsed, String> {
        let v: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        parse(&v, Lang::Ko)
    }

    fn run(args: &[&str]) -> Options {
        match p(args) {
            Ok(Parsed::Run(o)) => o,
            other => panic!("{args:?}: {other:?}"),
        }
    }

    #[test]
    fn ask_and_addresses_on_the_command_line_do_not_mix() {
        let o = run(&["--ask", "--consent", "y"]);
        assert!(o.ask && o.plan.is_empty());
        assert!(p(&["--ask", "www.example.com"])
            .unwrap_err()
            .contains("--ask"));
        assert!(p(&["--url", "ssh://192.0.2.1", "--ask"]).is_err());
        // 묻기와 섞이면 목록 파일을 읽지도 않는다 — 없는 파일이어도 '--ask' 까닭이다.
        assert!(p(&["--ask", "@MOCK_missing.txt"])
            .unwrap_err()
            .contains("--ask"));
    }

    /// 대상은 펼친 것까지 512개 — 넘으면 약관 전에 거절한다(코어 1.34.0 · 그 전에는 주소 50개).
    #[test]
    fn at_most_512_targets() {
        let many: Vec<String> = (0..513).map(|i| format!("h{i}.example")).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(p(&refs).unwrap_err().contains("512개"));
        assert_eq!(run(&refs[..512]).plan.targets.len(), 512);
        assert_eq!(run(&refs[..51]).plan.targets.len(), 51);
        // 펼친 합 513 — 510 + 2 + 1.
        let e = p(&["10.0.0.0/23", "10.0.2.0/30", "www.example.com"]).unwrap_err();
        assert!(e.contains("512개"), "{e}");
        assert_eq!(run(&["10.0.0.0/23", "10.0.2.0/30"]).plan.targets.len(), 512);
        assert!(p(&["10.0.0.0/8"]).unwrap_err().contains("512개"));
    }

    #[test]
    fn an_address_is_required() {
        assert!(p(&[]).unwrap_err().contains("점검할 주소"));
        assert!(p(&["--consent", "y"]).is_err());
        assert_eq!(p(&[""]).unwrap_err(), "주소는 비워 둘 수 없습니다.");
        let o = run(&["--url", "www.example.com", "ssh://192.0.2.1"]);
        assert_eq!(o.plan.targets.len(), 2);
        assert!(!o.plan.expanded());
        assert!(p(&["http://www.example.com"])
            .unwrap_err()
            .contains("https://, ssh://"));
    }

    #[test]
    fn ranges_are_expanded_before_the_terms() {
        let o = run(&["10.0.0.0/30", "--url=ssh://10.0.0.0/30:2222"]);
        assert_eq!(o.plan.targets.len(), 4);
        assert!(o.plan.expanded());
        for (args, want) in [
            (&["10.0.0.5/24"][..], "첫 주소"),
            (&["8.8.8.0/24"][..], "사설 대역"),
            (&["10.0.0.0/30:9100"][..], "9100~9107"),
            (&["https://10.0.0.0/24"][..], "경로"),
        ] {
            let e = p(args).unwrap_err();
            assert!(e.contains(want), "{args:?}: {e}");
            assert!(!e.contains("10.0.0.0/30") && !e.contains("8.8.8."), "{e}");
        }
    }

    #[test]
    fn cacert_is_refused_with_its_own_reason() {
        let e = p(&["www.example.com", "--cacert", "ca.pem"]).unwrap_err();
        assert_eq!(e, cacert_refusal(Lang::Ko));
        assert!(!e.contains("ca.pem"));
    }
}
