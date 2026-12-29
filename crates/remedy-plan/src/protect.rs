//! 1층 — 코어 내장 불변 보호 목록 (설계-03 §3).
//!
//! **플러그인도 사용자도 뒤집을 수 없다.** 화이트리스트 다섯 층 중 유일하게
//! 선언으로 우회할 수 없는 층이고, 그것이 이 층의 존재 이유다.
//!
//! # 규칙은 두 겹이다
//!
//! 디렉터리 단위 금지 + 개별 파일 조건부 허용. 악성코드는 실제로 `System32` 에
//! 드롭되므로(첫 플러그인 대상 EvilAI 의 탐지 조건에도 `\System32\` 가 들어간다)
//! **디렉터리를 통째로 막으면 첫 플러그인부터 동작하지 않고, 통째로 열면 OS
//! 파괴 경로가 열린다.**
//!
//! # 경로만으로는 부족하다
//!
//! 경로 보호 목록은 **종료를 막지 못한다** — 종료는 파일을 건드리는 동작이
//! 아니기 때문이다. 악성코드가 정상 프로세스명으로 위장하거나 인젝션한 경우
//! `image_path` 로 매칭하는 룰이 임계 시스템 프로세스를 지목할 수 있고,
//! `csrss.exe` · `winlogon.exe` 를 종료하면 **즉시 블루스크린**이다.

use remedy_sdk::catalog::Platform;
use remedy_sdk::normalize;

/// Windows 보호 경로 (설계-03 §3 의 목록 그대로). 환경변수는 호출자가 전개해 넘긴다.
///
/// `%SystemRoot%` 자체는 여기 없다. 목록에 없는 것을 보태면 그 하위가 통째로 잠겨
/// 첫 플러그인부터 동작하지 않는다. 그것을 통째로 지우는 시도는 다른 방식으로
/// 막힌다 — **대상이 보호 디렉터리를 품고 있으면 거부**한다.
const WINDOWS_DIRS: [&str; 7] = [
    r"%SystemRoot%\System32",
    r"%SystemRoot%\SysWOW64",
    r"%SystemRoot%\WinSxS",
    r"%SystemRoot%\Boot",
    r"%ProgramFiles%\Windows Defender",
    r"%ProgramFiles(x86)%\Windows Defender",
    // **코어의 작업 디렉터리** (설계-01 D7). 격리 컨테이너와 저널이 여기 있다.
    WINDOWS_WORK_DIR,
];
const WINDOWS_WORK_DIR: &str = r"%ProgramData%\remedy";

/// 코어의 작업 디렉터리를 여기 넣는 이유 (설계-01 D7).
///
/// > 자기 격리소·저널을 자기 삭제 대상으로 삼지 않는다. 코어의 작업 디렉터리는
/// > 1층 보호 목록에 준해 취급한다.
///
/// **격리 컨테이너가 되돌리기의 유일한 수단**이다. 그것을 지우면 복구가 끊기고,
/// 그때는 사고가 사고로 끝나지 않는다. 저널도 같다 — 무엇을 했는지 말할 수 있는
/// 유일한 기록이다.
///
/// `--state-dir` 로 다른 곳을 지정하면 그 경로는 이 목록에 없다. **그것은
/// 사용자가 의식적으로 고른 자리**이고, 기본 위치를 지키는 것이 이 항목의 몫이다.
const LINUX_WORK_DIR: &str = "/var/lib/remedy";

/// Linux 보호 경로.
const LINUX_DIRS: [&str; 11] = [
    "/bin",
    "/sbin",
    "/usr",
    "/lib",
    "/lib64",
    "/boot",
    "/proc",
    "/sys",
    "/dev",
    "/etc",
    // 코어의 작업 디렉터리 (설계-01 D7).
    LINUX_WORK_DIR,
];

/// 종료하면 즉시 시스템이 멈추는 프로세스 — 목록과 판정은 SDK 가 들고 있다
/// ([`remedy_sdk::catalog::is_critical_process`]). 실행기(`remedy-apply`)도 같은 것을 봐야 하고 그쪽은 이 크레이트를
/// 의존하지 않는다. **두 곳에 적으면 갈라진다.**
pub use remedy_sdk::catalog::PROTECTED_PIDS;

/// 보호 목록. 환경변수가 전개된 상태로 만든다.
#[derive(Debug, Clone)]
pub struct Protected {
    platform: Platform,
    /// 정규화·대소문자 접힘까지 끝난 비교용 경로.
    dirs: Vec<String>,
    /// 그 가운데 코어의 작업 디렉터리 — 하위 파일 하나도 지울 수 없는 곳이다.
    work_dir: String,
    /// 임계 프로세스의 진짜 실행 파일 자리 — 정확히 여기서 돌아야 진짜다.
    critical_paths: Vec<String>,
}

/// 왜 보호되는가. 감사 로그에 그대로 남는다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Protection {
    /// 보호 디렉터리 그 자체. 재귀 삭제는 항상 거부된다.
    ProtectedDirectory(String),
    /// 보호 디렉터리 **하위**. 개별 파일은 조건부로 허용된다.
    InsideProtectedDirectory(String),
    /// 드라이브 루트 또는 파일 시스템 루트.
    Root,
    /// 사용자 홈 디렉터리 자체.
    UserHome,
}

impl std::fmt::Display for Protection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // **두 언어로 짓는다.** 이 값은 가드 사유 문장 한가운데로 들어가고,
        // 그 사유는 종료 코드 5 로 고객에게 간다 (2026-09-16).
        let t = |ko: &str, en: &str| -> String {
            match remedy_sdk::i18n::current() {
                remedy_sdk::i18n::Lang::Ko => ko.to_string(),
                remedy_sdk::i18n::Lang::En => en.to_string(),
            }
        };
        let s = match self {
            Protection::ProtectedDirectory(d) => t(
                &format!("보호 디렉터리 '{d}' 자체"),
                &format!("the protected directory '{d}' itself"),
            ),
            Protection::InsideProtectedDirectory(d) => t(
                &format!("보호 디렉터리 '{d}' 하위"),
                &format!("inside the protected directory '{d}'"),
            ),
            Protection::Root => t("드라이브·파일시스템 루트", "a drive or filesystem root"),
            Protection::UserHome => t("사용자 홈 디렉터리 자체", "the user home directory itself"),
        };
        write!(f, "{s}")
    }
}

impl Protected {
    /// `expand` 는 `%NAME%` 를 전개한다. 전개하지 못한 항목은 **버리지 않고 그대로
    /// 둔다** — 조용히 사라지면 그 경로가 보호받지 못한다는 사실이 보이지 않는다.
    pub fn new(platform: Platform, expand: impl Fn(&str) -> String) -> Self {
        let (raw, work_dir): (&[&str], &str) = match platform {
            Platform::Windows => (&WINDOWS_DIRS, WINDOWS_WORK_DIR),
            _ => (&LINUX_DIRS, LINUX_WORK_DIR),
        };
        let key = |d: &str| normalize::boundary_key(&expand(d), platform);
        let dirs: Vec<String> = raw.iter().map(|d| key(d)).collect();
        let work_dir = key(work_dir);
        // 실행기와 같은 자리 — 뿌리만 전개한 `%SystemRoot%` 다.
        let critical_paths =
            remedy_sdk::catalog::critical_process_paths(platform, &expand("%SystemRoot%"))
                .iter()
                .map(|d| normalize::for_compare(d, platform))
                .collect();
        Self {
            platform,
            dirs,
            work_dir,
            critical_paths,
        }
    }

    /// 이 목록의 경로 비교 규칙.
    pub fn platform(&self) -> Platform {
        self.platform
    }

    /// 이 경로가 보호받는가. 받지 않으면 `None`.
    ///
    /// **운영체제가 여는 자리로 접어서 견준다**([`normalize::boundary_key`]) — 저장된 글자로 견주면 같은 자리를 가리키는
    /// 다른 표기가 목록을 비켜 간다.
    pub fn check(&self, path: &str) -> Option<Protection> {
        let p = normalize::boundary_key(path, self.platform);
        if p.is_empty() {
            return None;
        }
        if is_root(&p, self.platform) {
            return Some(Protection::Root);
        }
        if self.is_user_home(&p) {
            return Some(Protection::UserHome);
        }
        for d in &self.dirs {
            if p == *d {
                return Some(Protection::ProtectedDirectory(d.clone()));
            }
            if normalize::is_within(&p, d, self.platform) {
                return Some(Protection::InsideProtectedDirectory(d.clone()));
            }
        }
        None
    }

    /// **우리의 격리물 · 저널 · 열쇠가 있는 자리인가** — 작업 디렉터리 자신과 그 아래 전부.
    ///
    /// 다른 보호 디렉터리는 하위의 파일 하나를 지울 수 있게 열어 둔다(악성코드가 거기에 놓인다). 여기는 열지 않는다 —
    /// 치료 전으로 되돌리는 유일한 수단과 무엇을 했는지의 유일한 기록이고, 그것을 지우는 치료는 없다.
    pub fn holds_our_records(&self, path: &str) -> bool {
        let p = normalize::boundary_key(path, self.platform);
        !p.is_empty() && normalize::is_within(&p, &self.work_dir, self.platform)
    }

    /// 이 경로를 통째로 지우면 보호 디렉터리가 함께 사라지는가.
    ///
    /// 재귀 삭제는 대상 **자체**가 목록에 없어도 그 안의 보호 디렉터리를
    /// 파괴할 수 있다. "안에 있는가" 만 보면 이 방향을 통째로 놓친다.
    pub fn contains_protected(&self, path: &str) -> Option<String> {
        let p = normalize::boundary_key(path, self.platform);
        if p.is_empty() {
            return None;
        }
        self.dirs
            .iter()
            .find(|d| *d != &p && normalize::is_within(d, &p, self.platform))
            .cloned()
    }

    /// 이 파일 경로의 **표기**를 쓰기 · 삭제 대상으로 받으면 안 되는가.
    ///
    /// 운영체제가 적힌 글자와 다른 자리로 푸는 표기([`normalize::resolves_elsewhere`])는 어디를 가리키든 받지 않는다. 겹친
    /// 구분자는 접은 자리가 보호 대상이거나 보호 디렉터리를 품을 때만 받지 않는다 — 그 밖에서는 우리가 편 경로도 그 꼴일
    /// 수 있다([`normalize::doubled_separator`]).
    pub fn refuses_spelling(&self, path: &str) -> bool {
        normalize::resolves_elsewhere(path, self.platform)
            || (normalize::doubled_separator(path, self.platform)
                && (self.check(path).is_some() || self.contains_protected(path).is_some()))
    }

    /// `C:\Users\<사람>` 또는 `/home/<사람>` **자체**. 그 하위는 보호하지 않는다.
    fn is_user_home(&self, folded: &str) -> bool {
        let (prefix, depth) = match self.platform {
            // `C:\Users\alice` -> ["c:", "users", "alice"]
            Platform::Windows => ("users", 3usize),
            // `/home/alice` -> ["home", "alice"] (2)
            _ => ("home", 2usize),
        };
        let parts: Vec<&str> = folded
            .split(['\\', '/'])
            .filter(|s| !s.is_empty())
            .collect();
        if parts.len() != depth {
            return false;
        }
        match self.platform {
            Platform::Windows => parts[1] == prefix,
            _ => parts[0] == prefix,
        }
    }

    /// 이 프로세스를 종료하면 시스템이 즉시 멈추는가.
    ///
    /// **경로로 판정한다.** 이름만 보면 `C:\Temp\lsass.exe` 같은 위장이 보호를
    /// 얻고, 그러면 악성코드가 시스템 프로세스 이름을 쓰는 것만으로 치료를
    /// 회피한다 — 보호 목록이 공격자의 도구가 된다.
    ///
    /// 판정은 실행기와 같은 함수다([`remedy_sdk::catalog::is_critical_process`]) — 두 곳에 적으면 갈라진다.
    pub fn is_critical_process(&self, image_path: &str, pid: Option<u32>) -> bool {
        remedy_sdk::catalog::is_critical_process(
            self.platform,
            image_path,
            pid,
            &self.critical_paths,
        )
    }
}

fn is_root(folded: &str, platform: Platform) -> bool {
    match platform {
        // `c:`, `c:\`
        Platform::Windows => {
            let t = folded.trim_end_matches('\\');
            t.len() == 2 && t.ends_with(':')
        }
        _ => folded == "/",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn win() -> Protected {
        Protected::new(Platform::Windows, |s| {
            s.replace("%SystemRoot%", "C:\\Windows")
                .replace("%ProgramFiles(x86)%", "C:\\Program Files (x86)")
                .replace("%ProgramFiles%", "C:\\Program Files")
                .replace("%ProgramData%", "C:\\ProgramData")
        })
    }

    #[test]
    fn 코어의_작업_디렉터리는_자기_삭제_대상이_아니다() {
        // 설계-01 D7. **격리 컨테이너가 되돌리기의 유일한 수단**이고, 그것을
        // 지우면 복구가 끊긴다 — 그때는 사고가 사고로 끝나지 않는다.
        let p = win();
        assert_eq!(
            p.check(r"C:\ProgramData\remedy"),
            Some(Protection::ProtectedDirectory(
                r"c:\programdata\remedy".into()
            )),
            "작업 디렉터리 자체가 보호되지 않는다"
        );
        // 격리 컨테이너와 저널이 그 아래에 있다.
        for inside in [
            r"C:\ProgramData\remedy\quarantine\r1.rq",
            r"C:\ProgramData\remedy\journal\r1.jsonl",
            r"C:\ProgramData\remedy\remedy.lock",
        ] {
            assert!(
                matches!(
                    p.check(inside),
                    Some(Protection::InsideProtectedDirectory(_))
                ),
                "{inside} 이 보호되지 않는다"
            );
            assert!(p.holds_our_records(inside), "{inside}");
        }
        // 견줄 때는 접은 자리로 본다 — 앞의 표기 검사에 기대지 않는다.
        assert!(p.holds_our_records(r"C:\ProgramData\remedy.\machine.key"));
        // 옆 이름은 우리 것이 아니다 — 성분 경계로 봐야 한다.
        assert!(p.check(r"C:\ProgramData\remedy-other\x").is_none());
        assert!(!p.holds_our_records(r"C:\ProgramData\remedy-other\x"));
    }

    #[test]
    fn 리눅스에서도_작업_디렉터리를_지킨다() {
        let p = Protected::new(Platform::Linux, |s| s.to_string());
        assert!(p.check("/var/lib/remedy").is_some());
        assert!(p.check("/var/lib/remedy/quarantine/r1.rq").is_some());
    }

    #[test]
    fn protected_directory_itself_is_distinguished_from_its_contents() {
        // 이 구분이 규칙의 전부다. 디렉터리 자체는 재귀 삭제 불가, 하위 개별
        // 파일은 조건부 허용 — 하나로 뭉뚱그리면 첫 플러그인부터 못 쓰거나
        // OS 파괴 경로가 열린다.
        let p = win();
        assert_eq!(
            p.check("C:\\Windows\\System32"),
            Some(Protection::ProtectedDirectory(
                "c:\\windows\\system32".into()
            ))
        );
        assert!(matches!(
            p.check("C:\\Windows\\System32\\evil.dll"),
            Some(Protection::InsideProtectedDirectory(_))
        ));
    }

    #[test]
    fn case_and_separator_do_not_evade_protection() {
        let p = win();
        assert!(p.check("c:/windows/system32/x.dll").is_some());
        assert!(p.check("C:\\WINDOWS\\SYSTEM32").is_some());
    }

    #[test]
    fn sibling_prefix_is_not_protected() {
        // `C:\Windows\System32Extra` 는 System32 가 아니다. 성분 경계로 봐야 한다.
        let p = win();
        assert!(p.check("C:\\Windows\\System32Extra\\x.dll").is_none());
    }

    #[test]
    fn deleting_a_parent_that_holds_a_protected_dir_is_seen() {
        // **이 방향을 놓치면 `dir.delete_recursive C:\Windows` 가 통과한다.**
        // C:\Windows 는 설계-03 §3 의 목록에 없지만 그 안에 System32 가 있다.
        let p = win();
        assert!(
            p.check("C:\\Windows").is_none(),
            "목록에 없으므로 그 자체는 보호 대상이 아니다"
        );
        assert!(
            p.contains_protected("C:\\Windows").is_some(),
            "그러나 보호 디렉터리를 품고 있다"
        );
        assert!(
            p.contains_protected("C:\\").is_some(),
            "드라이브 루트도 마찬가지"
        );
        assert!(p.contains_protected("C:\\remedy-lab").is_none());
        // 자기 자신은 '품고 있다' 가 아니다 — 그것은 check() 가 볼 몫이다.
        assert!(p.contains_protected("C:\\Windows\\System32").is_none());
    }

    #[test]
    fn roots_and_user_home_itself_are_protected() {
        let p = win();
        assert_eq!(p.check("C:\\"), Some(Protection::Root));
        assert_eq!(p.check("D:"), Some(Protection::Root));
        assert_eq!(p.check("C:\\Users\\alice"), Some(Protection::UserHome));
        // 홈 **하위**는 보호하지 않는다. 악성코드가 사는 곳이 대개 여기다.
        assert!(p
            .check("C:\\Users\\alice\\AppData\\Local\\Programs\\x")
            .is_none());
    }

    #[test]
    fn ordinary_paths_are_not_protected() {
        let p = win();
        assert!(p.check("C:\\remedy-lab\\fixtures\\app\\main.js").is_none());
        assert!(p.check("").is_none());
    }

    #[test]
    fn critical_process_is_judged_by_path_not_name() {
        // **이 테스트가 보호 목록이 공격자의 도구가 되는 것을 막는다.**
        // 이름만으로 판정하면 악성코드가 lsass.exe 라는 이름을 쓰는 것만으로
        // 치료를 회피한다.
        let p = win();
        assert!(p.is_critical_process("C:\\Windows\\System32\\lsass.exe", None));
        assert!(!p.is_critical_process("C:\\Temp\\lsass.exe", None));
        assert!(!p.is_critical_process("C:\\Users\\a\\AppData\\lsass.exe", None));
        assert!(!p.is_critical_process("C:\\Windows\\System32\\notepad.exe", None));
        // 진짜 자리와 정확히 같아야 한다 — 폴더 이름만 같은 곳 · 진짜 파일이 없는 빈 자리(SysWOW64 에는 여섯이 없다)는
        // 보호하지 않는다. 대소문자는 가리지 않는다.
        assert!(!p.is_critical_process("C:\\Users\\Public\\system32\\lsass.exe", None));
        assert!(!p.is_critical_process("D:\\x\\SysWOW64\\csrss.exe", None));
        assert!(!p.is_critical_process("C:\\Windows\\System32x\\lsass.exe", None));
        assert!(!p.is_critical_process("c:\\windows\\syswow64\\SERVICES.EXE", None));
        assert!(p.is_critical_process("c:\\WINDOWS\\system32\\SERVICES.EXE", None));
        // 그 아래 하위 폴더(남이 쓸 수 있는 것이 있다)도 진짜 자리가 아니다.
        assert!(!p.is_critical_process(
            "C:\\Windows\\System32\\spool\\drivers\\color\\lsass.exe",
            None
        ));
        assert!(!p.is_critical_process("C:\\Windows\\SysWOW64\\Tasks\\csrss.exe", None));
        // 커널이 쓰는 이름 꼴은 Win32 꼴로 펴서 본다.
        assert!(p.is_critical_process("\\??\\C:\\Windows\\System32\\winlogon.exe", None));
        assert!(p.is_critical_process("\\SystemRoot\\System32\\smss.exe", None));
        assert!(p.is_critical_process("\\\\?\\C:\\Windows\\System32\\csrss.exe", None));
        assert!(!p.is_critical_process("\\SystemRoot\\Temp\\smss.exe", None));
    }

    #[test]
    fn linux_critical_process_is_systemd_or_init_at_its_real_place() {
        // 실행기와 같은 판정 — PID 1 밖에도 systemd · init 의 진짜 자리(usr 병합 전의 /lib/systemd 포함 · 업그레이드 직후의
        // ' (deleted)' 꼬리는 떼고)는 보호하고, 그 이름을 쓴 다른 자리와 진짜 파일이 없는 빈 자리는 보호하지 않는다. 리눅스
        // 자리에 Windows 임계 이름은 들지 않는다.
        let p = Protected::new(Platform::Linux, |s| s.to_string());
        assert!(p.is_critical_process("/usr/lib/systemd/systemd", None));
        assert!(p.is_critical_process("/lib/systemd/systemd", None));
        assert!(p.is_critical_process("/usr/lib/systemd/systemd (deleted)", None));
        assert!(p.is_critical_process("/sbin/init", None));
        assert!(p.is_critical_process("/usr/sbin/init", None));
        assert!(!p.is_critical_process("/usr/sbin/systemd", None));
        assert!(!p.is_critical_process("/sbin/systemd", None));
        assert!(!p.is_critical_process("/usr/lib/systemd/init", None));
        assert!(!p.is_critical_process("/tmp/x/sbin/systemd", None));
        assert!(!p.is_critical_process("/home/a/usr/lib/systemd/systemd", None));
        assert!(!p.is_critical_process("/usr/lib/systemd/systemd-journald", None));
        assert!(!p.is_critical_process("/usr/lib/systemd/user/systemd", None));
        assert!(!p.is_critical_process("/sbin/lsass.exe", None));
    }

    #[test]
    fn fixed_pids_are_protected_regardless_of_path() {
        let p = win();
        assert!(p.is_critical_process("C:\\Temp\\anything.exe", Some(4)));
        assert!(p.is_critical_process("/tmp/whatever", Some(1)));
        assert!(!p.is_critical_process("C:\\Temp\\anything.exe", Some(1234)));
    }

    #[test]
    fn linux_protection() {
        let p = Protected::new(Platform::Linux, |s| s.to_string());
        assert_eq!(p.check("/"), Some(Protection::Root));
        assert!(matches!(
            p.check("/usr"),
            Some(Protection::ProtectedDirectory(_))
        ));
        assert!(matches!(
            p.check("/usr/bin/evil"),
            Some(Protection::InsideProtectedDirectory(_))
        ));
        assert_eq!(p.check("/home/alice"), Some(Protection::UserHome));
        assert!(p.check("/home/alice/.config/evil").is_none());
        assert!(p.check("/opt/app/x").is_none());
    }
}
