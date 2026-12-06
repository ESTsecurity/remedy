//! `kex` 의 약관 — 연결하기 전에 한 번(문구는 2026-12-05 카드 · 6 ~ 9 는 2026-12-06 카드 — 대역 · 목록 파일). 묻고
//! 받는 일은 [`crate::consent`] 가 한다.

pub(crate) use crate::consent::{Answer, Via};
use remedy_sdk::i18n::Lang;
use std::io::{BufRead, Write};

/// 결과 파일에 싣는 약관 판.
pub(crate) const TERMS_VERSION: &str = "2026-12-06.1";

pub(crate) fn terms(lang: Lang) -> &'static str {
    lang.t(
        "이용 조건\n\
         1. 소유하거나 점검을 허락받은 서버에만 쓰십시오.\n\
         2. TLS 는 적은 주소에 키 교환 제안(ClientHello)을 두 번까지, SSH 는 식별 줄을 한 번 보내고 서버의 첫 응답만\n\
         \x20  읽고 닫습니다. 핸드셰이크를 끝내지 않고 데이터 · 계정 정보를 보내지 않으며 자동 수정은 하지 않습니다.\n\
         3. 연결은 2초 간격으로 맺지만 서버 접속 기록에 남을 수 있습니다.\n\
         4. TLS 결과는 그 주소로 가는 길의 가장 가까운 TLS 종단이 고른 것입니다.\n\
         5. 결과는 지정한 폴더에 저장됩니다. 서버 주소 같은 내부 정보가 들어가니 공유하기 전에 확인하십시오.\n\
         6. 대역이나 목록 파일을 적으면 그 안의 모든 주소에 연결합니다.\n\
         7. 대역 · 목록의 주소 모두를 소유하거나 점검을 허락받았을 때만 쓰십시오.\n\
         8. 대역 · 목록을 점검하기 전에 보안 · 망 담당에게 미리 알리십시오 — 보안 장비가 이 연결을 탐지할 수 있습니다.\n\
         9. OT · 생산 제어 · 의료 장비가 있는 망에는 쓰지 마십시오.\n",
        "Terms of use\n\
         1. Use this only on servers you own or are authorized to check.\n\
         2. For TLS it sends up to two key-exchange offers (ClientHello) to each address, for SSH one identification\n\
         \x20  line, and reads only the server's first answer before closing. No handshake is completed, no data or\n\
         \x20  credentials are sent, and nothing is changed.\n\
         3. Connections are 2 seconds apart, but they may appear in the server's logs.\n\
         4. A TLS result is what the nearest TLS endpoint on the path to that address chose.\n\
         5. Results are saved in the folder you choose. They contain internal details such as server addresses —\n\
         \x20  review them before sharing.\n\
         6. If you give a range or a list file, it connects to every address in it.\n\
         7. Use it only when you own, or are authorized to check, every address in the range or list.\n\
         8. Tell your security and network staff before checking a range or list — security devices may detect\n\
         \x20  these connections.\n\
         9. Do not use it on networks with OT, production control or medical equipment.\n",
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
        // 대역 · 목록의 넷(2026-12-06 카드) — 3항의 '2초 간격' 은 그대로 참이다.
        for item in [
            "6. 대역이나 목록 파일을 적으면 그 안의 모든 주소에 연결합니다.",
            "7. 대역 · 목록의 주소 모두를",
            "8. 대역 · 목록을 점검하기 전에 보안 · 망 담당에게",
            "9. OT · 생산 제어 · 의료 장비",
            "3. 연결은 2초 간격으로",
        ] {
            assert!(out.contains(item), "{item}: {out}");
        }
        let en = terms(Lang::En);
        for item in [
            "6. If you give a range",
            "7. Use it only when",
            "8. Tell your security",
            "9. Do not use it on networks with OT",
        ] {
            assert!(en.contains(item), "{item}");
        }
        assert_eq!(TERMS_VERSION, "2026-12-06.1");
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
