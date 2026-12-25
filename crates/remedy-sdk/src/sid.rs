//! Windows 계정의 종류를 SID 로 가른다 — 사람 · 시스템 · 모르는 종류.
//!
//! 수집(사용자 폴더 · 다른 사용자의 Run 값 · 작업 계정의 변수)과 계획(최상위 자리의 셈)이 **같은 한 벌**을 쓴다. 계획기는
//! 플랫폼 크레이트에 기댈 수 없어 여기 둔다.

/// Windows 의 SID 가 **사람 계정**의 것인가 — 로컬 · 회사 도메인 계정(`S-1-5-21-`)과 Microsoft Entra ID(옛 Azure AD)
/// 계정(`S-1-12-1-`).
///
/// 프로필 폴더(`%ALLUSERPROFILES%`) · 다른 사용자의 Run 값 · 작업 계정의 변수가 **이 하나로** 가른다. 자리마다 따로
/// 적던 1.39.2 까지는 셋 다 `S-1-5-21-` 만 봐서, Entra ID 계정의 사용자 폴더가 범위에서 빠졌다 — 로컬 계정의 폴더가
/// 하나라도 함께 있으면 빠졌다는 메모도 없었다.
///
/// 시스템 · 서비스 · 앱 풀 · 가상 계정(`S-1-5-18/19/20` · `-80-` · `-82-` · `-83-` · `-90-` · `-96-`)은 사람이 아니다 —
/// 그 프로필까지 열면 `C:\Windows\system32\config\systemprofile` 같은 자리가 사용자 폴더로 들어온다.
pub fn is_person_sid(sid: &str) -> bool {
    sid.starts_with("S-1-5-21-") || is_entra_sid(sid)
}

/// 사람 계정 가운데 **Microsoft Entra ID 계정**(`S-1-12-1-`)인가.
pub fn is_entra_sid(sid: &str) -> bool {
    sid.starts_with("S-1-12-1-")
}

/// Windows 의 SID 가 **알려진 시스템 · 서비스 계정**의 것인가 — `S-1-5-18/19/20` 과 `S-1-5-80` ~ `S-1-5-111`.
///
/// 뒤의 범위는 Windows SDK 의 `winnt.h` 가 서비스 · 가상 계정의 몫으로 잡아 둔 것이다(`SECURITY_MIN_BASE_RID` 0x50 ~
/// `SECURITY_MAX_BASE_RID` 0x6F) — 서비스(`-80-`) · IIS 앱 풀(`-82-`) · Hyper-V(`-83-`) · 창 관리자(`-90-`) · 글꼴 드라이버
/// (`-96-`)가 여기 든다. **`S-1-5-93-` 만 뺀다** — Windows 컨테이너의 사용자(`ContainerAdministrator` ·
/// `ContainerUser`)라, 그 폴더는 사람의 폴더처럼 쓰인다.
///
/// [`is_person_sid`] 와 이것이 모두 아닌 계정은 **모르는 종류**다 — 그 폴더를 보지 않았으므로 *위협 없음* 을 말하지
/// 않는다([`crate::artifact::Observation::unseen_accounts`]).
pub fn is_system_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-5-") else {
        return false;
    };
    match rest.split('-').next().map(str::parse::<u32>) {
        Some(Ok(18..=20)) => !rest.contains('-'),
        Some(Ok(n @ 80..=111)) => n != 93,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{is_entra_sid, is_person_sid, is_system_sid};

    #[test]
    fn person_sids_are_local_domain_and_entra_accounts_only() {
        for (sid, entra) in [
            ("S-1-5-21-1-2-3-500", false),
            ("S-1-5-21-1111111111-2222222222-3333333333-1001", false),
            ("S-1-12-1-1111111111-2222222222-3333333333-4444444444", true),
        ] {
            assert!(is_person_sid(sid) && !is_system_sid(sid), "{sid}");
            assert_eq!(is_entra_sid(sid), entra, "{sid}");
        }
        for sid in [
            "S-1-5-18",
            "S-1-5-19",
            "S-1-5-20",
            "S-1-5-32-544",
            "S-1-5-80-1-2-3-4-5",
            "S-1-5-82-1-2-3-4-5",
            "S-1-5-83-1-2-3-4",
            "S-1-5-90-0-1",
            "S-1-5-96-0-1",
            "S-1-5-210-1",
            "S-1-12-10-1",
            ".DEFAULT",
            "",
        ] {
            assert!(!is_person_sid(sid) && !is_entra_sid(sid), "{sid:?}");
        }
    }

    /// 어느 Windows 에나 있는 시스템 · 서비스 계정이 '모르는 종류' 로 넘어가면 정상 PC 가 6 이 된다. 거꾸로 범위 밖을
    /// 시스템으로 보면 보지 않은 계정을 두고 0 이 된다.
    #[test]
    fn system_sids_are_the_well_known_ones_and_the_service_range() {
        for sid in [
            "S-1-5-18",
            "S-1-5-19",
            "S-1-5-20",
            "S-1-5-80-1-2-3-4-5",
            "S-1-5-82-1-2-3-4-5",
            "S-1-5-83-1-2-3-4",
            "S-1-5-90-0-1",
            "S-1-5-94-1",
            "S-1-5-96-0-1",
            "S-1-5-111-1",
        ] {
            assert!(is_system_sid(sid), "{sid}");
        }
        for sid in [
            "S-1-5-93-2-1",
            "S-1-5-18-1",
            "S-1-5-21-1-2-3-500",
            "S-1-5-32-544",
            "S-1-5-79-1",
            "S-1-5-112-1",
            "S-1-15-2-1",
            "S-1-5-",
            ".DEFAULT",
            "",
        ] {
            assert!(!is_system_sid(sid), "{sid:?}");
        }
    }
}
