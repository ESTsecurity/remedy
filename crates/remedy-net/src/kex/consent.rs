//! `kex` 의 약관 — 연결하기 전에 한 번(문구는 2026-12-05 카드). 묻고 받는 일은 [`crate::consent`] 가 한다.

pub(crate) use crate::consent::{Answer, Via};
use remedy_sdk::i18n::Lang;
use std::io::{BufRead, Write};

/// 결과 파일에 싣는 약관 판.
pub(crate) const TERMS_VERSION: &str = "2026-12-05.1";

pub(crate) fn terms(lang: Lang) -> &'static str {
    lang.t(
        "이용 조건\n\
         1. 소유하거나 점검을 허락받은 서버에만 쓰십시오.\n\
         2. TLS 는 적은 주소에 키 교환 제안(ClientHello)을 두 번까지, SSH 는 식별 줄을 한 번 보내고 서버의 첫 응답만\n\
         \x20  읽고 닫습니다. 핸드셰이크를 끝내지 않고 데이터 · 계정 정보를 보내지 않으며 자동 수정은 하지 않습니다.\n\
         3. 연결은 2초 간격으로 맺지만 서버 접속 기록에 남을 수 있습니다.\n\
         4. TLS 결과는 그 주소로 가는 길의 가장 가까운 TLS 종단이 고른 것입니다.\n\
         5. 결과는 지정한 폴더에 저장됩니다. 서버 주소 같은 내부 정보가 들어가니 공유하기 전에 확인하십시오.\n",
        "Terms of use\n\
         1. Use this only on servers you own or are authorized to check.\n\
         2. For TLS it sends up to two key-exchange offers (ClientHello) to each address, for SSH one identification\n\
         \x20  line, and reads only the server's first answer before closing. No handshake is completed, no data or\n\
         \x20  credentials are sent, and nothing is changed.\n\
         3. Connections are 2 seconds apart, but they may appear in the server's logs.\n\
         4. A TLS result is what the nearest TLS endpoint on the path to that address chose.\n\
         5. Results are saved in the folder you choose. They contain internal details such as server addresses —\n\
         \x20  review them before sharing.\n",
    )
}

pub(crate) fn prompt(lang: Lang) -> &'static str {
    lang.t(
        "점검 권한이 있고 위 내용에 동의하십니까? [y/n]: ",
        "Are you authorized to check these servers, and do you agree to the above? [y/n]: ",
    )
}

/// 약관을 내고 답을 받는다. 동의했으면 `Some`.
pub(crate) fn ask(
    preset: Option<Answer>,
    lang: Lang,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Option<Via> {
    crate::consent::ask(terms(lang), prompt(lang), preset, lang, input, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(preset: Option<Answer>, typed: &str) -> (Option<Via>, String) {
        let mut out = Vec::new();
        let got = ask(preset, Lang::Ko, &mut typed.as_bytes(), &mut out);
        (got, String::from_utf8(out).unwrap())
    }

    #[test]
    fn terms_come_before_the_question_and_only_y_agrees() {
        let (got, out) = run(None, "y\n");
        assert_eq!(got, Some(Via::Prompt));
        assert!(out.find("이용 조건").unwrap() < out.find(prompt(Lang::Ko)).unwrap());
        assert!(out.contains("핸드셰이크를 끝내지 않고"), "{out}");
        assert_eq!(run(None, "n\n").0, None);
        assert_eq!(run(None, "").0, None, "EOF 는 동의가 아니다");
    }

    #[test]
    fn a_preset_answer_prints_the_terms_and_asks_nothing() {
        let (got, out) = run(Some(Answer::Yes), "");
        assert_eq!(got, Some(Via::Flag));
        assert!(out.contains("이용 조건"));
        assert!(out.contains("약관 동의: --consent y"));
        assert!(!out.contains(prompt(Lang::Ko)));
        let (got, _) = run(Some(Answer::No), "y\n");
        assert_eq!(got, None);
    }
}
