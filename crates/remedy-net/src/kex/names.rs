//! 엔진 상수 — 적용으로 세는 이름 · 기준 클라이언트의 키 교환 차례 · 탐침이 보내는 고정 키 몫.
//!
//! 적용으로 세는 것은 TLS 는 X25519MLKEM768 하나, SSH 는 [`SSH_PQ`] 다섯이다. 목록을 데이터 룰에 두지 않고
//! 엔진에 둔다 — 이름이 바뀌면 판독기도 함께 바뀌어야 하기 때문이다(2026-12-05 결정).

/// TLS 그룹 코드 — IANA TLS Supported Groups(2026-11-05) · RFC 10024.
pub(crate) const X25519MLKEM768: u16 = 0x11EC;
pub(crate) const X25519: u16 = 0x001D;
pub(crate) const SECP256R1: u16 = 0x0017;
pub(crate) const SECP384R1: u16 = 0x0018;

/// 이름으로 적는 데만 쓰는 표 — 적용으로 세는 것은 [`X25519MLKEM768`] 하나다.
const TLS_GROUPS: [(u16, &str); 10] = [
    (0x11EC, "X25519MLKEM768"),
    (0x11EB, "SecP256r1MLKEM768"),
    (0x11ED, "SecP384r1MLKEM1024"),
    (0x0200, "MLKEM512"),
    (0x0201, "MLKEM768"),
    (0x0202, "MLKEM1024"),
    (0x6399, "X25519Kyber768Draft00"),
    (0x001D, "X25519"),
    (0x0017, "secp256r1"),
    (0x0018, "secp384r1"),
];

/// 그룹 코드의 이름. 표에 없으면 `0x1234` 꼴.
pub(crate) fn group_name(code: u16) -> String {
    TLS_GROUPS
        .iter()
        .find(|(c, _)| *c == code)
        .map(|(_, n)| (*n).to_string())
        .unwrap_or_else(|| format!("0x{code:04X}"))
}

/// 서버 몫의 길이 — RFC 10024(X25519MLKEM768: ML-KEM 암호문 1088 + X25519 32) · RFC 8446 4.2.8.2.
pub(crate) fn server_share_len(group: u16) -> Option<usize> {
    match group {
        X25519MLKEM768 => Some(1120),
        X25519 => Some(32),
        SECP256R1 => Some(65),
        SECP384R1 => Some(97),
        _ => None,
    }
}

/// SSH 에서 PQC 로 세는 키 교환 이름(허용 목록).
pub(crate) const SSH_PQ: [&str; 5] = [
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
];

/// 기준 클라이언트의 키 교환 차례 — OpenSSH 10.0p2 `ssh -G` 의 `kexalgorithms`(2026-12-05 실측 · 10.6p2 의
/// 클라이언트 기본과도 같다). 서버는 클라이언트 차례로 처음 겹치는 것을 고른다(RFC 4253 7.1).
pub(crate) const OPENSSH_10_KEX: [&str; 12] = [
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group14-sha256",
];

/// 결과 JSON 의 `basis.ssh_reference`.
pub(crate) const OPENSSH_REFERENCE: &str = "OpenSSH_10.0p2";

/// 탐침이 보내는 ML-KEM-768 공개키(encapsulation key · 1184 B) — OpenSSL 3.5.10 의 키 생성에서 받은 공개 쪽이다.
///
/// - 비밀키는 컨테이너 파이프 안에서만 있었고 디스크에 쓰지 않았다. 탐침은 핸드셰이크를 끝내지 않으므로
///   비밀키가 필요 없다.
/// - 서버는 FIPS 203 7.2 의 모듈러 검사(계수 768개가 모두 3329 미만)를 하므로 무작위 바이트로 갈음하지 않는다.
/// - 하이브리드 몫은 `MLKEM768_EK ‖ X25519_SHARE` = 1216 B 이다(RFC 10024 4.1 — ML-KEM 이 앞).
pub(crate) const MLKEM768_EK: [u8; 1184] = unhex(concat!(
    "20d38d653aad1bc440b3131272f76bdffca998964df1172115930374aa3e0cd9",
    "a46c5c4725a63c5973b86478bef1151c16362f81a5abc694948081c59b6a00bf",
    "bcb52473a13b764c4c95bae5a42b9f6273b9698537b64cd0f93c8e973c99b837",
    "53189df8b85a8cd24a4001a12aa68d09d509712002cceb8a32bb3acd89b90911",
    "4b6755416f86ae5c98a3c541632b329cd39737b303131c4aa9fda59d9f673723",
    "e257d4991b6fb56eb2c08d45300c85123afcf599e1117f0d1c0a3854b51a5712",
    "f5256f56a806be698e0038739974a83fc96eecc3909a54cb357443c02b067645",
    "15f6ea0855d48760f217a9f002f70a9f8d93a61e429a1b085bfc137bd22c896f",
    "e9c718a92423c8b9ff634acef8185c993063304a643c479309c14c0b8679487c",
    "9e8cc6bc345621dc1e2e919e3b65a2ed7126f1016a16c969fafb7f8f94b0f168",
    "cde1791be1cacde39b38d2887d80ebb4ed9b3bcfac7e38b92654129c13e46264",
    "24136816322f215fd7d1708d37a9b0b17956d9835ec0762ad2c44ed9ba09fa49",
    "a0733777fa93e6b0cf8878427e85ae38b559b99c3dee53548746999f18b5b51b",
    "7e2a968677aabe3c079c2b927bc8d0312fc02c121c3d5c53b5d75570bb712355",
    "5c4309295aa1990596704304d28e158288ee39a5dad05a884cb5b87a0d71051c",
    "ccb97c695649624650677bc3ca3871c062499e451762113b856262e4b8646b51",
    "9a169558ebe30720ac7ae182a9e9a4c0c8e5ae481248cf4540284661808c5ddc",
    "90bac41c04409847b8158b7d928051a25584b253dca24a1800729e805ee2d4cc",
    "3496a9133432e3ca29bdfb8d74b9afae3c7e8679ae4ff21db756a5dc3987975b",
    "0cf0313d55d2503144a2606c654523757506566daa994f37902d7365fb5cc023",
    "83cb5c6765f7dc0b3f269d6c3131deca780672ac7f866c36f4322ac6a5be4a46",
    "bceb1c90ba90d5e6667eba827946cb8f46c6830a497199a554c4298e4603aa7b",
    "be87a718a5eb33a837ae124b0006480aad441b45b11184019fcf333cd2b12e31",
    "6947d4ac0b04ec42263c5a1623ab4edbc7d9300be7982f70d7cfcf8275acf496",
    "11d90848995e352b2377e847f2fb7023c1814df5281287b19c822617795c9558",
    "38375223c3a5a2b2e36d495b8fac872c7875c73498376143cc43164040861371",
    "3b9d1cf60c320c16d553ba97cb4f81d86000ba0447f286c8d6bda516764d9c8e",
    "72011c0ee43533f43f73c1cdb608831148470dcbcdce506956733d031787d8b7",
    "a380caa3180ca19cb21537160ceec87307db5ba7a8929808c48546077eba096a",
    "570ebba53d3fa825275548d59bc834acaa022b7556a910ead22ad5f6ad8fe652",
    "e5ca7ec36c22f8d92f2db42c0d4ba2ef5267c0f725bac6c264c91dda567f5cc0",
    "3f9561347b0a4ee88176c58c27a74c79c47c8158927c31581a1e8c4482b593d0",
    "e63124f585b2a98ea5d487d6bb921c72a1e9ec1d75e39a15912b0571b9fb687b",
    "56ac3e5a2259135ac74dc954bd3a61ba5c5409b5759041ca5e3a7f5e6c8910c2",
    "35f00149ea260b2abb3d17f2c059b0a22071359cd55ff7593f984176012932aa",
    "702ffaa655a7bc173504a1b145976933c93bc68334c6c74ae75f586ab8cfeb8a",
    "46d961f060f51c2d19bf0a721dc5268581c612c262dccd62d2e1bcec83a879df",
));

/// 탐침이 보내는 X25519 몫 — RFC 7748 6.1 의 'Alice 의 공개키'. 저차 점이 아니다(시험이 본다).
pub(crate) const X25519_SHARE: [u8; 32] =
    unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");

/// 16진 글자를 바이트 배열로 — 길이나 글자가 틀리면 컴파일 때 멈춘다.
const fn unhex<const N: usize>(s: &str) -> [u8; N] {
    let b = s.as_bytes();
    assert!(b.len() == N * 2, "16진 길이가 맞지 않는다");
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = nibble(b[2 * i]) << 4 | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("16진 소문자가 아니다"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// FIPS 203 7.2 의 모듈러 검사 그대로 — 계수 768개가 모두 3329 미만이고 다시 지으면 원래 바이트다.
    #[test]
    fn the_mlkem768_key_is_1184_bytes_with_coefficients_below_3329() {
        let t = &MLKEM768_EK[..1152];
        let mut coeffs = Vec::with_capacity(768);
        for c in t.chunks(3) {
            let (b0, b1, b2) = (u16::from(c[0]), u16::from(c[1]), u16::from(c[2]));
            coeffs.push(b0 | (b1 & 0x0F) << 8);
            coeffs.push(b1 >> 4 | b2 << 4);
        }
        assert_eq!(coeffs.len(), 768);
        assert!(coeffs.iter().all(|&d| d < 3329), "계수가 3329 이상이다");
        let again: Vec<u8> = coeffs
            .chunks(2)
            .flat_map(|d| {
                [
                    (d[0] & 0xFF) as u8,
                    ((d[0] >> 8) | (d[1] & 0x0F) << 4) as u8,
                    (d[1] >> 4) as u8,
                ]
            })
            .collect();
        assert_eq!(again, t, "다시 지은 바이트가 다르다");
        assert_eq!(MLKEM768_EK.len() - 1152, 32, "rho 는 32 B 다");
    }

    /// 옮겨 적다 바뀐 것을 잡는다.
    #[test]
    fn the_mlkem768_key_and_share_match_the_recorded_digests() {
        assert_eq!(
            hex(&Sha256::digest(MLKEM768_EK)),
            "4376d517e6d6ab898f304affc73e0153864e4e662c4130fcc0c78cc410fdfc42"
        );
        let mut share = MLKEM768_EK.to_vec();
        share.extend_from_slice(&X25519_SHARE);
        assert_eq!(share.len(), 1216);
        assert_eq!(
            hex(&Sha256::digest(&share)),
            "0c068ee6daabe0f1ca3212d97212a01c7bb5f114ce71e3ba04d289238361d6b6"
        );
    }

    /// RFC 7748 6.1 의 값이고, 알려진 저차 점 인코딩에 들지 않는다.
    #[test]
    fn the_x25519_share_is_the_rfc7748_public_key_and_not_a_low_order_point() {
        assert_eq!(
            hex(&X25519_SHARE),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        let field = |low: u8| {
            let mut p = [0xFFu8; 32];
            p[0] = low;
            p[31] = 0x7F;
            hex(&p)
        };
        let low_order = [
            hex(&[0u8; 32]),
            {
                let mut one = [0u8; 32];
                one[0] = 1;
                hex(&one)
            },
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800".to_string(),
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157".to_string(),
            field(0xEC),
            field(0xED),
            field(0xEE),
        ];
        assert!(!low_order.contains(&hex(&X25519_SHARE)), "저차 점이다");
    }

    /// 목록이 닫혀 있고 기준 차례의 PQ 가 모두 적용 목록 안이다.
    #[test]
    fn pq_lists_are_closed_and_the_reference_starts_with_mlkem() {
        assert_eq!(OPENSSH_10_KEX[0], "mlkem768x25519-sha256");
        for n in OPENSSH_10_KEX.iter().take(3) {
            assert!(SSH_PQ.contains(n), "{n} 가 SSH_PQ 에 없다");
        }
        for n in OPENSSH_10_KEX.iter().skip(3) {
            assert!(!SSH_PQ.contains(n), "{n} 는 PQ 가 아니다");
        }
        let mut all: Vec<&str> = OPENSSH_10_KEX.to_vec();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), OPENSSH_10_KEX.len(), "기준 목록에 중복이 있다");
        let mut pq: Vec<&str> = SSH_PQ.to_vec();
        pq.sort_unstable();
        pq.dedup();
        assert_eq!(pq.len(), SSH_PQ.len(), "PQ 목록에 중복이 있다");
    }

    #[test]
    fn group_names_cover_the_iana_codes() {
        assert_eq!(group_name(X25519MLKEM768), "X25519MLKEM768");
        assert_eq!(group_name(X25519), "X25519");
        assert_eq!(group_name(SECP256R1), "secp256r1");
        assert_eq!(group_name(0x1234), "0x1234");
        assert_eq!(server_share_len(X25519MLKEM768), Some(1120));
        assert_eq!(server_share_len(0x11EB), None);
    }
}
