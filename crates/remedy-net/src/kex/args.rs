//! `remedy-net kex` 의 명령줄 — 주소는 자리 인자로도 `--url` 로도(본체가 `--url` 로 넘긴다), 옵션은 앞뒤 어디에나.
//!
//! 거절은 **연결 · 약관 · 결과 폴더보다 먼저** 한다. 거절 문장은 주소를 되풀이하지 않는다.

use super::consent::Answer;
use super::input::Endpoint;
use super::pace::MAX_TARGETS;
use crate::cmdline::{tokens, Arg};
use crate::output::{local_path, DEFAULT_OUT_DIR};
use remedy_sdk::i18n::Lang;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Options {
    pub(crate) targets: Vec<String>,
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
        targets: Vec::new(),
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
    for w in words {
        match w {
            Arg::Flag("help") => return Ok(Parsed::Help),
            Arg::Flag(_) => o.ask = true,
            Arg::Positional(a) | Arg::Value("url", a) => push(&mut o.targets, &a, lang)?,
            Arg::Value("cacert", _) => return Err(cacert_refusal(lang).to_string()),
            Arg::Value("out-dir", v) => o.out_dir = local_path(v, lang)?,
            Arg::Value(_, v) => o.consent = Some(Answer::parse(&v, lang)?),
        }
    }
    if o.ask {
        // 묻기로 했으면 명령줄의 주소와 섞지 않는다 — 어느 쪽이 대상인지 한 가지로 남게.
        if !o.targets.is_empty() {
            return Err(lang
                .t(
                    "--ask 는 주소를 물어 받습니다 — 명령줄의 주소와 함께 쓸 수 없습니다.",
                    "--ask reads the addresses interactively — it cannot be combined with addresses on the command line.",
                )
                .to_string());
        }
        return Ok(Parsed::Run(o));
    }
    if o.targets.is_empty() {
        return Err(lang
            .t(
                "점검할 주소를 적으십시오 — remedy-net kex 주소 [주소 ...] [옵션]",
                "give the addresses to check — remedy-net kex ADDRESS [ADDRESS ...] [options]",
            )
            .to_string());
    }
    for raw in &o.targets {
        Endpoint::parse(raw).map_err(|e| e.message(lang).to_string())?;
    }
    Ok(Parsed::Run(o))
}

fn push(targets: &mut Vec<String>, raw: &str, lang: Lang) -> Result<(), String> {
    if raw.trim().is_empty() || targets.len() >= MAX_TARGETS {
        return Err(lang
            .t(
                "주소는 비워 둘 수 없고 50개까지 적을 수 있습니다.",
                "an address cannot be empty, and at most 50 addresses can be given.",
            )
            .to_string());
    }
    targets.push(raw.to_string());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Parsed, String> {
        let v: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        parse(&v, Lang::Ko)
    }

    #[test]
    fn ask_and_addresses_on_the_command_line_do_not_mix() {
        let Ok(Parsed::Run(o)) = p(&["--ask", "--consent", "y"]) else {
            panic!("거절됐다");
        };
        assert!(o.ask && o.targets.is_empty());
        assert!(p(&["--ask", "www.example.com"])
            .unwrap_err()
            .contains("--ask"));
        assert!(p(&["--url", "ssh://192.0.2.1", "--ask"]).is_err());
    }

    #[test]
    fn at_most_fifty_addresses() {
        let many: Vec<String> = (0..51).map(|i| format!("h{i}.example")).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(p(&refs).unwrap_err().contains("50개"));
        assert!(p(&refs[..50]).is_ok());
    }

    #[test]
    fn an_address_is_required() {
        assert!(p(&[]).unwrap_err().contains("점검할 주소"));
        assert!(p(&["--consent", "y"]).is_err());
        let Ok(Parsed::Run(o)) = p(&["--url", "www.example.com", "ssh://192.0.2.1"]) else {
            panic!("거절됐다");
        };
        assert_eq!(o.targets.len(), 2);
        assert!(p(&["http://www.example.com"])
            .unwrap_err()
            .contains("https://, ssh://"));
    }

    #[test]
    fn cacert_is_refused_with_its_own_reason() {
        let e = p(&["www.example.com", "--cacert", "ca.pem"]).unwrap_err();
        assert_eq!(e, cacert_refusal(Lang::Ko));
        assert!(!e.contains("ca.pem"));
    }
}
