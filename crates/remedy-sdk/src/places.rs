//! 자리가 정해진 대상의 **그 자리** — 수집기가 읽는 곳이자 계획 가드가 허락하는 곳이다.
//!
//! 지속성 · 서비스 · 자동 실행 · 인증서 · hosts 는 플러그인이 위치를 적지 않는다. 그래서 그 치료 동작에는 읽기
//! 상한(`scan_roots`)을 대지 않는데, 대신 댈 것이 없으면 남이 만든 계획이 그 동작의 이름으로 아무 파일이나 가리킬 수
//! 있다. 수집기가 읽는 자리만 받으면 우리가 세운 계획은 그대로 지나고 나머지는 걸린다.
//!
//! **표는 여기 하나뿐이다.** 수집기와 가드가 따로 적으면 갈라지고, 그러면 볼 수는 있는데 지울 수는 없는 자리가 생긴다.

use crate::catalog::{Op, Platform};

/// 사용자 칸이 있는 시스템 crontab.
pub const CRON_FILES: [&str; 1] = ["/etc/crontab"];
/// 사용자 칸이 있는 시스템 crontab 조각들이 사는 폴더.
pub const CRON_DIRS: [&str; 1] = ["/etc/cron.d"];
/// 사용자 칸이 없는 개인 crontab 이 사는 폴더. 파일 이름이 곧 사용자다.
pub const CRON_SPOOLS: [&str; 2] = ["/var/spool/cron/crontabs", "/var/spool/cron"];
/// `run-parts` 가 도는 폴더.
///
/// **일정은 폴더 이름이 정한다.** 그래서 따로 들고 다니지 않는다 — `source` 에
/// 그대로 남고, 룰은 `source starts_with "/etc/cron.daily/"` 로 묻는다.
pub const RUN_PARTS: [&str; 4] = [
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
];
/// systemd 시스템 유닛이 사는 자리. 뒤로 갈수록 우선순위가 높다.
pub const SYSTEM_UNIT_DIRS: [&str; 4] = [
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/run/systemd/system",
    "/etc/systemd/system",
];
/// systemd 사용자 유닛이 사는 자리. 홈 아래는 [`HOME_UNIT_DIR`] 이다.
pub const USER_UNIT_DIRS: [&str; 3] = [
    "/usr/lib/systemd/user",
    "/etc/systemd/user",
    "/run/systemd/user",
];
/// 홈 아래의 사용자 유닛 폴더.
pub const HOME_UNIT_DIR: &str = ".config/systemd/user";
/// SysV · OpenRC 시작 스크립트 폴더.
pub const INIT_SCRIPT_DIR: &str = "/etc/init.d";
/// Upstart 작업 폴더.
pub const UPSTART_DIR: &str = "/etc/init";
/// XDG 자동 실행 폴더. 홈 아래는 [`HOME_AUTOSTART_DIR`] 이다.
pub const AUTOSTART_DIRS: [&str; 2] = ["/etc/xdg/autostart", "/usr/share/gnome/autostart"];
/// 홈 아래의 자동 실행 폴더.
pub const HOME_AUTOSTART_DIR: &str = ".config/autostart";
/// 로그온 셸이 읽는 조각들의 폴더.
pub const PROFILE_DIRS: [&str; 1] = ["/etc/profile.d"];
/// CA 인증서가 파일로 놓이는 자리 — (저장소 이름, 폴더).
pub const CERT_DIRS: [(&str, &str); 4] = [
    // 손으로 더한 CA. **악성 루트 CA 가 들어오는 자리**다.
    ("local", "/usr/local/share/ca-certificates"),
    ("system", "/usr/share/ca-certificates"),
    // rpm 계열의 같은 두 자리.
    ("local", "/etc/pki/ca-trust/source/anchors"),
    ("system", "/usr/share/pki/ca-trust-source/anchors"),
];
/// hosts 파일 — 환경 변수는 부르는 쪽이 편다.
pub fn hosts_file(platform: Platform) -> &'static str {
    match platform {
        Platform::Windows => r"%SystemRoot%\System32\drivers\etc\hosts",
        _ => "/etc/hosts",
    }
}

/// 고정 자리에서 모으는 대상의 동작 `op` 이 **파일 경로** `target` 을 다뤄도 되는가 — 수집기가 그 동작의 대상을 읽는
/// 자리인가. 그런 동작이 아니면 거짓이다.
///
/// Windows 에서 이 동작들의 대상은 hosts 말고는 레지스트리 값 · 등록 경로라 파일 경로로 오지 않는다 — 왔다면 우리가 세운
/// 계획이 아니다. `.` · `..` 처럼 다른 자리로 풀리는 표기는 부르는 쪽이 먼저 거절한다
/// ([`crate::normalize::resolves_elsewhere`]).
pub fn is_fixed_place(op: Op, target: &str, platform: Platform) -> bool {
    if op == Op::HostsRestoreLine {
        return match platform {
            Platform::Windows => is_windows_hosts(target),
            _ => target == hosts_file(platform),
        };
    }
    if platform == Platform::Windows {
        return false;
    }
    match op {
        Op::PersistenceDisable | Op::PersistenceDelete => {
            is_cron_place(target) || (target.ends_with(".timer") && is_unit_place(target))
        }
        Op::ServiceClearRecovery | Op::ServiceStop | Op::ServiceDisable | Op::ServiceDelete => {
            (target.ends_with(".service") && is_unit_place(target))
                || under(target, INIT_SCRIPT_DIR)
                || (target.ends_with(".conf") && under(target, UPSTART_DIR))
        }
        Op::AutorunRemove => {
            any_under(target, &PROFILE_DIRS)
                || (target.ends_with(".desktop")
                    && (any_under(target, &AUTOSTART_DIRS)
                        || under_home(target, HOME_AUTOSTART_DIR)))
        }
        Op::CertStoreRemove => CERT_DIRS.iter().any(|(_, d)| under(target, d)),
        _ => false,
    }
}

/// cron 의 대상은 `<파일>:<줄 번호>` 이고, `run-parts` 폴더의 스크립트는 파일 그대로다. 줄 번호 없이 crontab 을 가리키면
/// 줄 하나가 아니라 파일 전체다 — 받지 않는다.
fn is_cron_place(target: &str) -> bool {
    let line_of = match target.rsplit_once(':') {
        Some((file, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => Some(file),
        _ => None,
    };
    any_under(target, &RUN_PARTS)
        || line_of.is_some_and(|file| {
            CRON_FILES.contains(&file)
                || any_under(file, &CRON_DIRS)
                || any_under(file, &CRON_SPOOLS)
        })
}

fn is_unit_place(target: &str) -> bool {
    any_under(target, &SYSTEM_UNIT_DIRS)
        || any_under(target, &USER_UNIT_DIRS)
        || under_home(target, HOME_UNIT_DIR)
}

/// `<드라이브>:\<Windows 폴더>\System32\drivers\etc\hosts` 인가. Windows 폴더의 이름은 묻지 않는다 — 계획은 다른 기계의
/// 스냅샷으로도 세우므로 지금 기계의 `%SystemRoot%` 로 견줄 수 없다.
fn is_windows_hosts(target: &str) -> bool {
    let parts: Vec<&str> = target.split(['\\', '/']).collect();
    let [drive, windows, tail @ ..] = parts.as_slice() else {
        return false;
    };
    let is_drive = matches!(drive.as_bytes(), [d, b':'] if d.is_ascii_alphabetic());
    is_drive
        && !windows.is_empty()
        && tail.len() == 4
        && tail
            .iter()
            .zip(["system32", "drivers", "etc", "hosts"])
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// `dir` **아래**인가 — `dir` 자신은 아니다.
fn under(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir)
        .and_then(|rest| rest.strip_prefix('/'))
        .is_some_and(|name| !name.is_empty())
}

fn any_under(path: &str, dirs: &[&str]) -> bool {
    dirs.iter().any(|d| under(path, d))
}

/// 어느 홈의 `dir` 아래인가. 홈은 수집기가 보는 것과 같다 — `/root` 와 `/home` 바로 아래의 폴더.
fn under_home(path: &str, dir: &str) -> bool {
    let inside = path.strip_prefix("/root/").or_else(|| {
        path.strip_prefix("/home/")
            .and_then(|rest| rest.split_once('/'))
            .filter(|(user, _)| !user.is_empty())
            .map(|(_, rest)| rest)
    });
    inside.is_some_and(|rest| under(rest, dir))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 수집기가 내는 대상의 꼴은 모두 받는다.
    #[test]
    fn what_the_collector_reads_is_a_fixed_place() {
        for (op, target) in [
            (Op::PersistenceDisable, "/etc/crontab:7"),
            (Op::PersistenceDelete, "/etc/cron.d/x:3"),
            (Op::PersistenceDelete, "/var/spool/cron/crontabs/root:12"),
            (Op::PersistenceDelete, "/var/spool/cron/alice:1"),
            (Op::PersistenceDelete, "/etc/cron.daily/x"),
            (Op::PersistenceDisable, "/etc/systemd/system/x.timer"),
            (
                Op::PersistenceDelete,
                "/home/alice/.config/systemd/user/x.timer",
            ),
            (Op::ServiceStop, "/usr/lib/systemd/system/x.service"),
            (Op::ServiceClearRecovery, "/lib/systemd/system/x.service"),
            (Op::ServiceDisable, "/run/systemd/user/x.service"),
            (Op::ServiceDelete, "/root/.config/systemd/user/x.service"),
            (Op::ServiceDelete, "/etc/init.d/x"),
            (Op::ServiceDelete, "/etc/init/x.conf"),
            (Op::AutorunRemove, "/etc/xdg/autostart/x.desktop"),
            (Op::AutorunRemove, "/usr/share/gnome/autostart/x.desktop"),
            (Op::AutorunRemove, "/home/alice/.config/autostart/x.desktop"),
            (Op::AutorunRemove, "/etc/profile.d/x.sh"),
            (
                Op::CertStoreRemove,
                "/usr/local/share/ca-certificates/x.crt",
            ),
            (
                Op::CertStoreRemove,
                "/etc/pki/ca-trust/source/anchors/x.pem",
            ),
            (Op::HostsRestoreLine, "/etc/hosts"),
        ] {
            assert!(
                is_fixed_place(op, target, Platform::Linux),
                "{op:?} '{target}' 을 받지 않는다"
            );
        }
        for hosts in [
            r"C:\Windows\System32\drivers\etc\hosts",
            r"c:\windows\system32\drivers\etc\hosts",
            r"D:\WINNT\system32\drivers\etc\hosts",
        ] {
            assert!(is_fixed_place(
                Op::HostsRestoreLine,
                hosts,
                Platform::Windows
            ));
        }
    }

    /// 그 동작의 자리가 아니면 받지 않는다 — 폴더 자신 · 이름만 닮은 옆 폴더 · 다른 동작의 자리 · 홈이 아닌 곳의 같은
    /// 꼬리.
    #[test]
    fn anywhere_else_is_not() {
        for (op, target) in [
            (Op::PersistenceDelete, "/home/alice/thesis.txt"),
            (Op::PersistenceDelete, "/etc/shadow"),
            (Op::PersistenceDelete, "/etc/cron.d"),
            (Op::PersistenceDelete, "/etc/cron.d/"),
            // 줄 번호가 없으면 파일 전체다.
            (Op::PersistenceDelete, "/etc/crontab"),
            (Op::PersistenceDelete, "/etc/cron.d/x"),
            (Op::PersistenceDelete, "/var/spool/cron/crontabs/root"),
            (Op::PersistenceDelete, "/etc/cron.data/x:1"),
            (Op::PersistenceDelete, "/etc/crontab.bak:1"),
            (Op::PersistenceDelete, "/etc/systemd/system/x.service"),
            (Op::ServiceDelete, "/etc/systemd/system/x.timer"),
            (Op::ServiceDelete, "/etc/init/x"),
            (Op::ServiceDelete, "/srv/.config/systemd/user/x.service"),
            (
                Op::ServiceDelete,
                "/home/alice/a/.config/systemd/user/x.service",
            ),
            (Op::ServiceDelete, "/home//.config/systemd/user/x.service"),
            (Op::AutorunRemove, "/home/alice/.config/autostart/x"),
            (Op::AutorunRemove, "/home/alice/.bashrc"),
            (Op::CertStoreRemove, "/etc/ssl/private/x.pem"),
            (Op::HostsRestoreLine, "/etc/passwd"),
            (Op::FileDelete, "/etc/cron.d/x"),
        ] {
            assert!(
                !is_fixed_place(op, target, Platform::Linux),
                "{op:?} '{target}' 을 받는다"
            );
        }
        for (op, target) in [
            (Op::HostsRestoreLine, r"C:\Users\alice\hosts"),
            (Op::HostsRestoreLine, r"C:\System32\drivers\etc\hosts"),
            (
                Op::HostsRestoreLine,
                r"C:\Users\alice\System32\drivers\etc\hosts",
            ),
            (
                Op::HostsRestoreLine,
                r"\\srv\Windows\System32\drivers\etc\hosts",
            ),
            (Op::HostsRestoreLine, "/etc/hosts"),
            (Op::AutorunRemove, r"C:\Users\alice\notes.txt"),
            (Op::PersistenceDelete, r"C:\Windows\System32\Tasks\x"),
            (Op::ServiceDelete, r"C:\Windows\x.exe"),
            (Op::CertStoreRemove, r"C:\x.cer"),
        ] {
            assert!(
                !is_fixed_place(op, target, Platform::Windows),
                "{op:?} '{target}' 을 받는다"
            );
        }
    }
}
