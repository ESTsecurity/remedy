//! remedy-winmods — Windows 프로세스에 실린 모듈 (목표 기준 7 의 마지막 항목), 그리고 권한을 올려 이 프로그램을
//! 다시 여는 호출 하나([`relaunch_elevated`]), 그리고 실행 파일이 무엇을 어디서 싣고 부르는지 정하는 호출
//! 둘 — 시스템 폴더([`system_windows_dir`])와 DLL 을 찾는 자리([`restrict_dll_search_to_system32`]), 레지스트리 값을
//! 늘어놓는 호출 하나([`registry_values`]).
//!
//! # 저장소에서 `unsafe` 를 쓰는 둘째 크레이트다
//!
//! 권한을 올려 다시 여는 `ShellExecuteExW`(`runas`)도 안전 래퍼가 없는 Windows 호출이라 여기 둔다 — 그
//! 함수 하나 때문에 `unsafe` 예외 크레이트를 하나 더 세우지 않는다. 시스템 폴더를 묻는
//! `GetSystemWindowsDirectoryW` 와 DLL 을 찾는 자리를 정하는 `SetDefaultDllDirectories` 도 같은 까닭으로 여기
//! 둔다 — 본체(`remedy`)와 동반 모듈(`remedy-net`)이 함께 쓴다. `RegEnumValueW` 는 `winreg` 가 감싸지만 이름 칸이 OS 의
//! 상한보다 작아 여기서 직접 부른다(1.40.0).
//!
//! 모듈 목록은 Toolhelp 스냅숏(`CreateToolhelp32Snapshot` · `Module32FirstW/NextW`)으로 얻고, 스냅숏이
//! `ERROR_MORE_DATA` 로 실패한 프로세스(경로가 ANSI 255바이트를 넘는 모듈이 실림)만 `K32EnumProcessModulesEx` ·
//! `K32GetModuleFileNameExW` 로 다시 받는다. 모두 안전 래퍼가 없다 — `sysinfo` 는 실행 파일
//! 경로까지만 주고, Linux 처럼 읽을 파일(`/proc/<pid>/maps`)도 없다. `remedy-platform` 의 `forbid` 를 푸는
//! 대신 이 호출과 그 둘레(프로세스 열기 · 보호 수준 · 끝났는지 · 닫기)를 이 크레이트 하나에 가둔다 —
//! `remedy-wintrust` 와 같은 판단이다(설계-04 §1). 다른 크레이트는 `forbid(unsafe_code)` 를 그대로 두고,
//! `xtask arch` 가 예외 목록 밖의 크레이트를 막는다.
//!
//! 모두 kernel32 의 함수다 — `psapi.dll` 의 같은 함수는 배포본의 임포트에 DLL 하나를 더한다.
//!
//! # 답은 넷이다 — 읽음 · 끝남 · 보호 · 거부
//!
//! 2026-11-12 랩 VM(Windows 10 22H2 · 관리자 · 프로세스 158개) 실측:
//!
//! | 답 | 수 | 무엇 |
//! |---|---|---|
//! | [`Modules::Read`] | 139 | SYSTEM 서비스까지 관리자 토큰으로 열린다 |
//! | [`Modules::Protected`] | 16 | 보호 프로세스(PPL) — Defender · 백신 서비스 · `csrss` · `System` 등. 여는 것부터 거부된다 |
//! | [`Modules::Gone`] | 1 | `Idle`(pid 0) — 열 수 있는 프로세스가 아니다. 묻는 사이에 끝난 것도 여기다(다른 회차에 `conhost` 하나) |
//! | [`Modules::Refused`] | 2 | 보호 프로세스가 아닌데 목록만 거부한다 — 스스로를 지키는 보안 제품(nProtect 의 둘) |
//!
//! **보호는 거부가 아니다.** 보호 프로세스는 OS 가 정한 서명의 모듈만 싣는다 — PHP 의 DLL 은
//! 실릴 수 없다. 그것을 거부로 세면 모든 Windows 가 늘 관측 불완전이 된다.
//!
//! # 디버그 권한을 켜지 않는다
//!
//! 같은 실측에서 `SeDebugPrivilege` 를 끈 토큰과 켠 토큰의 답이 같았다(읽음 140 · 나머지 19 가 같은
//! 목록). 관리자 토큰만으로 SYSTEM 서비스(서비스로 띄운 Apache 가 그 자리다)의 모듈이 읽힌다 —
//! 쓰지 않는 권한을 켜지 않는다.

/// 한 프로세스의 모듈을 물은 답.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Modules {
    /// 읽었다 — 실린 모듈의 경로(실행 파일 자신을 포함한다)를 OS 가 준 차례로.
    Read(Vec<String>),
    /// 묻는 사이에 끝났거나 그런 pid 가 없다. **거부가 아니다** — 열거와 읽기 사이에 프로세스가
    /// 끝나는 것은 정상이다.
    Gone,
    /// 보호 프로세스(PPL)다. 서명된 모듈만 실을 수 있어 PHP · Node 의 모듈이 들어갈 자리가 아니다.
    Protected,
    /// 보호 프로세스가 아닌데 목록을 내주지 않았다. 못 본 것이므로 부르는 쪽이 **거부로 적는다.**
    Refused,
}

/// pid 하나의 모듈을 묻는다.
///
/// Windows 밖에서는 늘 [`Modules::Refused`] 다 — 이 크레이트를 부르는 곳은 Windows 백엔드뿐이고,
/// 다른 플랫폼에서 불렸다면 그것은 *읽지 못했다* 로 말해야 한다(빈 목록이 *"모듈이 없다"* 가 되지
/// 않게).
pub fn modules_of(pid: u32) -> Modules {
    #[cfg(windows)]
    {
        imp::modules_of(pid)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        Modules::Refused
    }
}

/// 한 프로세스의 실행 파일을 **열지 않고** 물은 답([`image_paths_of`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Image {
    /// 실행 파일 경로 — 장치 경로(`\Device\HarddiskVolume3\…`)를 드라이브 문자(`C:\…`)로, 네트워크 공유
    /// (`\Device\Mup\server\share\…`)를 UNC(`\\server\share\…` · 2026-12-18)로 바꾼 것.
    Path(String),
    /// **실행 파일이 없는 프로세스**다 — 커널이 띄운 최소 프로세스(`System` · `Secure System` · `Registry` ·
    /// `MemCompression` · `vmmemWSL`). 파일에서 실린 것이 없어 모듈도 없다 — 못 본 것이 없으니 **거부가 아니다.**
    /// OS 의 답이 성공인데 이름이 비었거나 장치 경로가 아닌(`\` 로 시작하지 않는) 짧은 이름일 때다 — 파일에서 띄운
    /// 프로세스는 늘 장치 경로를 받는다(2026-11-19 실측: `System` · `Secure System` 은 빈 이름, 나머지 셋은 짧은 이름).
    NoFile,
    /// 모른다 — 묻는 사이에 끝났거나, 묻지 못했거나, 드라이브 문자로도 UNC(네트워크 공유 · 2026-12-18)로도 바꿀 수
    /// 없는 자리(문자 없는 볼륨 · 연결한 드라이브의 리디렉터 꼴)다. 부르는 쪽은 그 프로세스를 열어 물은 값을 쓴다
    /// (`remedy-platform` 의 Windows 백엔드).
    Unknown,
}

/// pid 마다 **실행 파일** — 프로세스를 **열지 않고** OS 에 묻는다(`NtQuerySystemInformation` 의
/// `SystemProcessIdInformation`). 답은 [`Image`] 셋 중 하나다.
///
/// # 왜 필요한가 (1.25.0 · 2026-11-19 실측)
///
/// 실제 PC(Windows 11 · 관리자로 연 콘솔)에서 빠른 검사 가운데 모듈 칸을 보는 점검 셋(Node2Shell · PHP 세션 ·
/// PHP2Shell — `Scope::process_modules`)마다 *"접근이 거부된 디렉터리 열기 37회"* 가 서고 셋 모두 6 이 됐다. 거부된 것은 폴더가 아니라 **실행 파일 경로를 읽지 못한 프로세스**였고(`pid N`), 그 32개
/// 표본은 보안 제품이 아니라 서비스 계정으로 도는 평범한 Windows · 서비스 프로세스였다 — `csrss` · `fontdrvhost` ·
/// `conhost` · `dwm` · `WUDFHost` · `WmiPrvSE` · `NgcIso` 등. 관리자 토큰으로도 그 프로세스의 DACL 이 여는 것을 막아
/// `sysinfo` 의 경로도, 가장 좁은 권한의 [`modules_of`] 도 거부됐다(랩 VM 은 원격 셸이라 이 일이 없었다). 이 호출은
/// 열지 않으므로 그 DACL 에 걸리지 않는다 — 디버그 권한을 켜지 않는다는 결정(위 *디버그 권한을 켜지 않는다*)도
/// 그대로다. 같은 PC 의 32개 표본은 이 길로 모두 경로를 얻었다.
///
/// 경로를 모르는 채로 그 프로세스를 *룰과 상관없다* 고 건너뛰지 않는 까닭: IIS 의 앱 풀 계정으로 도는 `php-cgi.exe`
/// 처럼 판정의 대상이 바로 그런 프로세스일 수 있다. 경로를 알면 룰이 그 경로로 판정하고, 수집기는 *경로가 보이는
/// 거부* 를 관측 불완전으로 세지 않는다(`remedy-collect` 의 `processes`).
///
/// 같은 PC 에서 이 길로도 경로가 없는 것은 실행 파일이 없는 최소 프로세스뿐이었다([`Image::NoFile`] — `System` ·
/// `Secure System` · `Registry` · `MemCompression` · WSL 의 `vmmemWSL` · 관리자가 아닌 셸에서 프로세스 전부를 쟀다).
/// 그것은 열지 못하면 모듈 거부로 돌아오므로 부르는 쪽이 모듈을 묻지 않는다.
///
/// Windows 밖에서는 모두 [`Image::Unknown`] 이다.
pub fn image_paths_of(pids: &[u32]) -> Vec<Image> {
    #[cfg(windows)]
    {
        imp::image_paths_of(pids)
    }
    #[cfg(not(windows))]
    {
        vec![Image::Unknown; pids.len()]
    }
}

/// UAC 창에서 [아니요]를 골랐다 — `ERROR_CANCELLED`.
pub const DECLINED: u32 = 1223;

/// 이 프로그램을 **관리자 권한으로 다시 연다** — 사용자 계정 컨트롤(UAC) 창이 뜬다(목표 remedy_시연전_안정화
/// D8). 탐색기에서 더블클릭한 메뉴는 권한 없이 뜨고, 검사 · 치료는 관리자 권한이 있어야 돈다.
///
/// `Ok(())` 는 새 창이 떴다는 뜻이다 — 부르는 쪽은 제 창을 닫는다. `Err` 는 Win32 오류 번호다([`DECLINED`] 는
/// 사람이 거절한 것). Windows 밖에서는 늘 `Err(0)` 이다.
pub fn relaunch_elevated(exe: &std::path::Path, dir: &std::path::Path) -> Result<(), u32> {
    #[cfg(windows)]
    {
        elevate::relaunch(exe, dir)
    }
    #[cfg(not(windows))]
    {
        let _ = (exe, dir);
        Err(0)
    }
}

/// Windows 시스템 폴더(`C:\Windows`) — **OS 에 묻는다**(`GetSystemWindowsDirectoryW`). 프로세스 환경 변수는 보지
/// 않는다. 묻지 못하면 `None` 이고, Windows 밖에서도 `None` 이다.
///
/// `GetWindowsDirectoryW` 가 아니라 이 함수인 까닭: 여러 사용자가 함께 쓰는 터미널 서비스에서 앞의 것은 사용자마다의
/// 폴더를 줄 수 있다. 이것은 늘 기계 공용의 시스템 폴더다.
pub fn system_windows_dir() -> Option<String> {
    #[cfg(windows)]
    {
        loader::system_windows_dir()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// 실행 중에 싣는 DLL 을 **System32 에서만** 찾게 한다(`SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`) —
/// 프로세스 전체에 걸리므로 실행 파일의 `main` 이 맨 먼저 부른다. 시작할 때 싣는 DLL 은 링크 때 같은 범위를
/// 선언한다(각 실행 파일의 `build.rs`).
///
/// 성공하면 참이다. Windows 밖에서는 할 일이 없어 늘 참이다.
pub fn restrict_dll_search_to_system32() -> bool {
    #[cfg(windows)]
    {
        loader::restrict_dll_search_to_system32()
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// 레지스트리 값 하나([`registry_values`]).
#[cfg(windows)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryValue {
    pub name: String,
    /// 값의 종류 번호(`REG_SZ` = 1 …).
    pub kind: u32,
    /// 값의 바이트. 이름만 물었으면 비어 있다.
    pub data: Vec<u8>,
}

/// 연 키(`key` — `RegOpenKeyExW` 가 준 핸들)의 값을 OS 가 준 차례로 모두 낸다(코어 1.40.0). `Err` 는 Win32 오류 번호다.
///
/// - 이름 칸을 **OS 의 상한**(16,383글자)에 맞춰 잡는다 — 어떤 이름이든 한 번에 들어온다.
/// - `with_data` 가 거짓이면 **값의 내용을 읽지 않는다.** OS 에 이름과 종류만 묻는다.
/// - 한 값을 읽지 못하면 그 자리에 `Err` 를 두고 다음 값으로 간다. 키 자체를 읽을 수 없으면 `Err` 하나를 두고 멈춘다.
#[cfg(windows)]
pub fn registry_values(key: isize, with_data: bool) -> Vec<Result<RegistryValue, u32>> {
    registry::values(key as _, with_data)
}

#[cfg(windows)]
mod registry {
    //! 호출부. 넘기는 버퍼는 [`values`] 의 지역 값이고, 넘기는 크기는 늘 그 버퍼의 칸 수다 — OS 가 고쳐 쓴 크기를 다음
    //! 호출에 넘기지 않는다.

    use super::RegistryValue;
    use windows_sys::Win32::Foundation::{
        ERROR_INVALID_DATA, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
    };
    use windows_sys::Win32::System::Registry::{RegEnumValueW, HKEY};

    /// 값 이름의 상한 16,383글자와 끝의 NUL(learn.microsoft.com/windows/win32/sysinfo/registry-element-size-limits).
    const NAME_CHARS: usize = 16_384;
    /// 처음 칸(바이트). 모자라면 OS 가 말한 크기로 늘려 다시 묻는다.
    const FIRST_BYTES: usize = 2_048;
    /// 묻는 사이에 값이 계속 커져도 끝없이 돌지 않게 센다.
    const TRIES: usize = 8;

    enum One {
        Value(RegistryValue),
        /// 이 값만 읽지 못했다.
        Skip(u32),
        End,
        /// 키를 더 읽을 수 없다.
        Stop(u32),
    }

    pub(super) fn values(key: HKEY, with_data: bool) -> Vec<Result<RegistryValue, u32>> {
        let mut name = vec![0u16; NAME_CHARS];
        let mut data = vec![0u8; if with_data { FIRST_BYTES } else { 0 }];
        let mut out = Vec::new();
        for index in 0..=u32::MAX {
            match one(key, index, &mut name, &mut data) {
                One::Value(v) => out.push(Ok(v)),
                One::Skip(e) => out.push(Err(e)),
                One::End => break,
                One::Stop(e) => {
                    out.push(Err(e));
                    break;
                }
            }
        }
        out
    }

    /// `index` 번째 값 하나. `data` 가 비었으면 내용을 묻지 않는다.
    fn one(key: HKEY, index: u32, name: &mut [u16], data: &mut Vec<u8>) -> One {
        let with_data = !data.is_empty();
        for _ in 0..TRIES {
            let (mut chars, mut kind, mut bytes) = (name.len() as u32, 0u32, data.len() as u32);
            let (data_ptr, bytes_ptr) = if with_data {
                (data.as_mut_ptr(), &mut bytes as *mut u32)
            } else {
                (std::ptr::null_mut(), std::ptr::null_mut())
            };
            // SAFETY: `name` · `data` 는 부르는 동안 사는 버퍼이고 `chars` · `bytes` 는 그 칸 수 그대로다(고리마다 다시
            // 잡는다). 내용을 묻지 않을 때는 문서가 허용하는 널을 두 자리에 함께 준다. 핸들이 틀리면 OS 가 오류로 답한다.
            let rc = unsafe {
                RegEnumValueW(
                    key,
                    index,
                    name.as_mut_ptr(),
                    &mut chars,
                    std::ptr::null(),
                    &mut kind,
                    data_ptr,
                    bytes_ptr,
                )
            };
            match rc {
                ERROR_SUCCESS => {
                    let Some(Ok(name)) = name.get(..chars as usize).map(String::from_utf16) else {
                        return One::Skip(ERROR_INVALID_DATA);
                    };
                    let data = match with_data {
                        true => data.get(..bytes as usize).unwrap_or_default().to_vec(),
                        false => Vec::new(),
                    };
                    return One::Value(RegistryValue { name, kind, data });
                }
                ERROR_NO_MORE_ITEMS => return One::End,
                // 내용 칸이 모자랐다 — OS 가 말한 크기로 늘린다. 이름 칸은 상한이라 모자라지 않는다.
                ERROR_MORE_DATA if with_data && bytes as usize > data.len() => {
                    data.resize(bytes as usize, 0);
                }
                ERROR_MORE_DATA => return One::Skip(rc),
                _ => return One::Stop(rc),
            }
        }
        One::Skip(ERROR_MORE_DATA)
    }
}

#[cfg(windows)]
mod loader {
    //! 호출부. 넘기는 버퍼는 이 함수의 지역 값이고, 넘기는 크기는 늘 그 버퍼의 칸 수다.

    use windows_sys::Win32::System::LibraryLoader::{
        SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

    /// 처음 칸(UTF-16 글자). 시스템 폴더는 거의 늘 이 안에 든다.
    const FIRST_CHARS: usize = 260;
    /// 칸이 모자라면 OS 가 말한 크기로 늘려 다시 묻는다 — 그 사이에 값이 바뀌는 일은 없지만 끝없이 돌지 않게 센다.
    const TRIES: usize = 3;

    pub(super) fn system_windows_dir() -> Option<String> {
        let mut chars = FIRST_CHARS;
        for _ in 0..TRIES {
            let mut buf = vec![0u16; chars];
            // SAFETY: `buf` 는 `chars` 칸의 지역 값이고 그 수를 그대로 넘긴다. 쓰인 글자 수만 읽는다.
            let n =
                unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
            if n == 0 {
                return None;
            }
            if n < buf.len() {
                return Some(String::from_utf16_lossy(&buf[..n]));
            }
            // 칸이 모자랐다 — 답은 끝의 NUL 까지 센 필요한 칸 수다.
            chars = n + 1;
        }
        None
    }

    pub(super) fn restrict_dll_search_to_system32() -> bool {
        // SAFETY: 포인터를 받지 않는 호출이다.
        unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) != 0 }
    }
}

#[cfg(windows)]
mod elevate {
    //! 호출부. 넘기는 문자열은 모두 이 함수의 지역 값(NUL 로 끝나는 UTF-16)이고 호출이 끝날 때까지 산다.

    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    pub(super) fn relaunch(exe: &std::path::Path, dir: &std::path::Path) -> Result<(), u32> {
        let verb = wide(std::ffi::OsStr::new("runas"));
        let file = wide(exe.as_os_str());
        let directory = wide(dir.as_os_str());
        // SAFETY: 모든 칸이 정수 · 포인터 · 공용체인 C 구조체라 0 바이트가 올바른 값이다.
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        // 부른 쪽은 곧바로 끝난다 — 실행이 끝까지 간 뒤에 돌아오게 한다(문서의 권고).
        info.fMask = SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpDirectory = directory.as_ptr();
        info.nShow = SW_SHOWNORMAL;
        // SAFETY: `info` 와 그것이 가리키는 세 문자열은 이 함수의 지역 값이고 호출이 끝날 때까지 산다.
        if unsafe { ShellExecuteExW(&mut info) } != 0 {
            Ok(())
        } else {
            // SAFETY: 같은 스레드에서 바로 앞 호출의 오류를 읽는다.
            Err(unsafe { GetLastError() })
        }
    }
}

#[cfg(windows)]
mod imp {
    //! 호출부. **이 모듈만 `unsafe` 를 쓴다** — 핸들은 [`Owned`] 가 닫고, 구조체 · 버퍼는 Rust 가 소유한
    //! 지역 값이며, 넘기는 크기는 늘 그 값의 크기다.
    //!
    //! # 목록은 Toolhelp 스냅숏 한 번으로 받는다
    //!
    //! 처음에는 `K32EnumProcessModulesEx` 로 핸들을 받고 모듈마다 `K32GetModuleFileNameExW` 로 경로를
    //! 물었다. 그 함수는 부를 때마다 대상 프로세스의 로더 목록을 **처음부터 다시 걷는다** — 모듈 수의 제곱으로
    //! 늘어 랩 VM(프로세스 160여 개)에서 검사 하나에 5초쯤 들었다. 스냅숏(`CreateToolhelp32Snapshot`)은 목록을
    //! 한 번에 경로째 준다.
    //!
    //! # 스냅숏이 통째로 실패하는 프로세스만 처음 길로 다시 받는다(2026-12-19)
    //!
    //! 스냅숏의 경로는 ACP(ANSI) 글자로 255바이트까지다. **그보다 긴 경로의 모듈이 하나라도 실리면 잘리는 것이 아니라
    //! 스냅숏 전체가 `ERROR_MORE_DATA` 로 실패한다** — 랩 VM(Windows 10 22H2 · ACP 949 — 64 · 32비트 프로세스 ·
    //! LongPathsEnabled 0 · 1)과 Windows 11 26300(ACP 949 — 64 · 32비트 · LongPathsEnabled 0)에서 같았고, 경계는 글자가
    //! 아니라 바이트다(ASCII 255/256 글자 · CP949 한글 255/256 바이트에서 갈림). 다른 ACP 는 재지 않았다. 1.39.1 까지는 그 프로세스가 [`Modules::Refused`] 라 짧은 경로의 다른 모듈까지 잃었다. 그 프로세스만
    //! [`enumerate`] 로 다시 받는다 — 제곱 비용은 그 프로세스에만 든다. 스냅숏은 ACP 밖 글자를 `?` 로 주는데(태국 문자 실측),
    //! 지금 룰은 ASCII 파일 이름으로 견주어 판정이 바뀌지 않아 그대로 둔다.

    use super::{Image, Modules};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_BAD_LENGTH, ERROR_INSUFFICIENT_BUFFER,
        ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, ERROR_PARTIAL_COPY, HANDLE,
        HMODULE, INVALID_HANDLE_VALUE, MAX_PATH, STILL_ACTIVE,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W, TH32CS_SNAPMODULE,
        TH32CS_SNAPMODULE32,
    };
    use windows_sys::Win32::System::ProcessStatus::{
        K32EnumProcessModulesEx, K32GetModuleFileNameExW, LIST_MODULES_ALL,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, GetProcessInformation, OpenProcess, ProcessProtectionLevelInfo,
        PROCESS_PROTECTION_LEVEL_INFORMATION, PROCESS_QUERY_INFORMATION,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ, PROTECTION_LEVEL_NONE,
    };

    /// 스냅숏을 다시 묻는 횟수 — 막 뜨거나 끝나는 프로세스는 `ERROR_PARTIAL_COPY` · `ERROR_BAD_LENGTH` 를
    /// 내고, 문서가 다시 물으라고 한다.
    const SNAPSHOT_TRIES: usize = 3;
    /// 모듈 수의 상한. 넘으면 목록을 다 읽지 못한 것이라 [`Modules::Refused`] 로 말한다 — 앞쪽만 담으면
    /// 뒤쪽 모듈을 겨눈 룰이 조용히 미탐이 된다.
    const MAX_MODULES: usize = 65_536;
    /// 긴 경로 한 줄의 칸(UTF-16). 긴 경로(`\\?\`)의 상한이 32,767 글자다.
    const PATH_CHARS: usize = 32_768;

    /// 연 핸들(프로세스 · 스냅숏). 떨어질 때 닫는다.
    struct Owned(HANDLE);

    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: 만든 쪽이 유효한 핸들만 담고, 이 값은 여기서 한 번만 닫힌다.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    /// 시험이 제 프로세스에 DLL 을 싣는다(긴 경로 모듈의 시험). 실패하면 `None`.
    #[cfg(test)]
    pub(super) fn load_for_test(path: &str) -> Option<usize> {
        let w: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `w` 는 NUL 로 끝나는 지역 버퍼다. 돌려준 핸들은 `free_for_test` 가 내린다.
        let h = unsafe { windows_sys::Win32::System::LibraryLoader::LoadLibraryW(w.as_ptr()) };
        (!h.is_null()).then_some(h as usize)
    }

    /// [`load_for_test`] 가 실은 DLL 을 내린다.
    #[cfg(test)]
    pub(super) fn free_for_test(h: usize) {
        // SAFETY: `load_for_test` 가 돌려준 핸들을 한 번만 내린다.
        unsafe { windows_sys::Win32::Foundation::FreeLibrary(h as HMODULE) };
    }

    /// 프로세스를 연다. 실패하면 Win32 오류 번호.
    fn open(pid: u32, access: u32) -> Result<Owned, u32> {
        // SAFETY: 포인터를 받지 않는 호출이다. 돌려준 핸들은 `Owned` 가 소유한다.
        let h = unsafe { OpenProcess(access, 0, pid) };
        if h.is_null() {
            // SAFETY: 같은 스레드에서 바로 앞 호출의 오류를 읽는다.
            Err(unsafe { GetLastError() })
        } else {
            Ok(Owned(h))
        }
    }

    pub(super) fn modules_of(pid: u32) -> Modules {
        // **pid 0 은 Toolhelp 에서 '이 프로세스' 다** — `Idle` 의 목록으로 제 모듈을 내면 안 된다.
        if pid == 0 {
            return Modules::Gone;
        }
        match snapshot(pid) {
            Ok(paths) => Modules::Read(paths),
            // 그런 pid 가 없다 — 열거 뒤에 끝난 프로세스가 여기로 온다.
            Err(ERROR_INVALID_PARAMETER) => Modules::Gone,
            // 경로가 ANSI 255바이트를 넘는 모듈이 하나라도 실리면 스냅숏 전체가 이것으로 실패한다(위 머리) — 그 프로세스만
            // 모듈마다 경로를 묻는 길로 다시 받고, 그마저 못 받으면 아래처럼 가른다(부분 목록을 `Read` 로 내지 않는다).
            Err(ERROR_MORE_DATA) => relisted(enumerate(pid), || classify(pid)),
            Err(_) => classify(pid),
        }
    }

    /// 스냅숏이 `ERROR_MORE_DATA` 로 실패한 프로세스를 다시 받은 답 — 받았으면 `Read`, 못 받았으면 `classify` 의 답(끝남 ·
    /// 보호 · 거부). 부분 목록 · 빈 목록을 `Read` 로 내지 않는다.
    pub(super) fn relisted(
        got: Result<Vec<String>, u32>,
        classify: impl FnOnce() -> Modules,
    ) -> Modules {
        match got {
            Ok(paths) => Modules::Read(paths),
            Err(_) => classify(),
        }
    }

    /// 시험이 Toolhelp 스냅숏의 오류를 본다 — 긴 경로 모듈의 시험이 고침의 갈래를 지났다는 전제를 단정한다.
    #[cfg(test)]
    pub(super) fn snapshot_error_for_test(pid: u32) -> Option<u32> {
        snapshot(pid).err()
    }

    /// 목록을 내주지 않은 프로세스가 끝났는가 · 보호 프로세스인가 · 거부인가 — 가장 좁은 권한으로
    /// 묻는다(보호 프로세스도 그 권한은 내준다).
    fn classify(pid: u32) -> Modules {
        let p = match open(pid, PROCESS_QUERY_LIMITED_INFORMATION) {
            Ok(p) => p,
            Err(ERROR_INVALID_PARAMETER) => return Modules::Gone,
            Err(_) => return Modules::Refused,
        };
        if exited(&p) {
            return Modules::Gone;
        }
        let mut info = PROCESS_PROTECTION_LEVEL_INFORMATION { ProtectionLevel: 0 };
        let size = std::mem::size_of::<PROCESS_PROTECTION_LEVEL_INFORMATION>() as u32;
        // SAFETY: `info` 는 이 함수의 지역 값이고, 넘기는 크기는 그 구조체의 크기 그대로다.
        let ok = unsafe {
            GetProcessInformation(
                p.0,
                ProcessProtectionLevelInfo,
                (&mut info as *mut PROCESS_PROTECTION_LEVEL_INFORMATION).cast(),
                size,
            )
        };
        // 묻지 못했으면 보호라고 짐작하지 않는다 — 못 본 것은 거부다.
        if ok != 0 && info.ProtectionLevel != PROTECTION_LEVEL_NONE {
            Modules::Protected
        } else {
            Modules::Refused
        }
    }

    /// 그 프로세스가 이미 끝났는가.
    fn exited(p: &Owned) -> bool {
        let mut code = 0u32;
        // SAFETY: `code` 는 이 함수의 지역 값이다.
        let ok = unsafe { GetExitCodeProcess(p.0, &mut code) };
        ok != 0 && code != STILL_ACTIVE as u32
    }

    /// 모듈 경로 전부(32비트 프로세스의 모듈도). 실패하면 Win32 오류 번호.
    fn snapshot(pid: u32) -> Result<Vec<String>, u32> {
        let mut last = ERROR_PARTIAL_COPY;
        for _ in 0..SNAPSHOT_TRIES {
            // SAFETY: 포인터를 받지 않는 호출이다. 돌려준 핸들은 `Owned` 가 소유한다.
            let h =
                unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
            if h == INVALID_HANDLE_VALUE {
                // SAFETY: 같은 스레드에서 바로 앞 호출의 오류를 읽는다.
                last = unsafe { GetLastError() };
                if last == ERROR_PARTIAL_COPY || last == ERROR_BAD_LENGTH {
                    continue;
                }
                return Err(last);
            }
            let snap = Owned(h);
            return walk(&snap, pid);
        }
        Err(last)
    }

    /// 스냅숏의 모듈을 차례로 읽는다.
    fn walk(snap: &Owned, pid: u32) -> Result<Vec<String>, u32> {
        // SAFETY: 모든 칸이 정수 · 포인터 · 정수 배열인 C 구조체라 0 바이트가 올바른 값이다.
        let mut entry: MODULEENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
        let mut out = Vec::new();
        // SAFETY: `entry` 는 이 함수의 지역 값이고 `dwSize` 를 그 크기로 채웠다.
        let mut ok = unsafe { Module32FirstW(snap.0, &mut entry) };
        let mut long: Option<Owned> = None;
        while ok != 0 {
            if out.len() >= MAX_MODULES {
                return Err(ERROR_PARTIAL_COPY);
            }
            let n = entry
                .szExePath
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExePath.len());
            if n + 1 >= MAX_PATH as usize {
                // 칸을 다 채웠다 — 잘렸을 수 있다. 긴 경로 API 로 다시 묻고, 못 물으면 그 모듈은 넣지
                // 않는다(잘린 경로는 다른 파일을 가리킨다). 2026-12-19 에 잰 두 빌드에서는 이 갈래가 서지 않았다 —
                // Toolhelp 는 경로를 자르지 않고 스냅숏 전체를 실패시킨다(위 머리). 다른 빌드를 위해 남겨 둔다.
                if long.is_none() {
                    long = open(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ).ok();
                }
                if let Some(p) = &long {
                    if let Some(path) = long_path(p, entry.hModule) {
                        out.push(path);
                    }
                }
            } else if n > 0 {
                out.push(String::from_utf16_lossy(&entry.szExePath[..n]));
            }
            // SAFETY: 위와 같다 — 같은 지역 값을 다시 채운다.
            ok = unsafe { Module32NextW(snap.0, &mut entry) };
        }
        Ok(out)
    }

    /// 긴 경로 하나. 그 사이에 내려간 모듈이거나 칸을 다 채우면 `None`.
    fn long_path(p: &Owned, m: HMODULE) -> Option<String> {
        let mut buf = vec![0u16; PATH_CHARS];
        module_path(p, m, &mut buf).ok()
    }

    /// 모듈 하나의 경로(`buf` 는 [`PATH_CHARS`] 칸). 실패하면 Win32 오류 번호 — 칸을 다 채운 답은 잘렸을 수 있어 실패로
    /// 친다. 그 사이에 내려간 모듈의 핸들로 물으면 `ERROR_INVALID_HANDLE` 이다(2026-12-19 실측).
    fn module_path(p: &Owned, m: HMODULE, buf: &mut [u16]) -> Result<String, u32> {
        // SAFETY: `buf` 는 부르는 쪽의 버퍼이고 그 길이를 그대로 넘긴다. 쓰인 글자 수만 읽는다.
        let n =
            unsafe { K32GetModuleFileNameExW(p.0, m, buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if n == 0 {
            // SAFETY: 같은 스레드에서 바로 앞 호출의 오류를 읽는다.
            return Err(unsafe { GetLastError() });
        }
        if n >= buf.len() {
            return Err(ERROR_INSUFFICIENT_BUFFER);
        }
        Ok(String::from_utf16_lossy(&buf[..n]))
    }

    /// 스냅숏이 `ERROR_MORE_DATA` 로 실패한 프로세스의 모듈 경로 전부 — `K32EnumProcessModulesEx`(`LIST_MODULES_ALL` —
    /// 32비트 프로세스의 모듈도)로 핸들을 받고 모듈마다 [`module_path`] 로 묻는다. 경로가 UTF-16 그대로라 길이 · 글자의
    /// 제한이 없다. 모듈 수의 제곱으로 느려 그런 프로세스에만 쓴다(위 머리). 32비트 프로세스의 시스템 모듈은 Toolhelp 와
    /// 달리 `SysWOW64` 가 아니라 `System32` 로 적힌다(2026-12-19 랩 실측).
    fn enumerate(pid: u32) -> Result<Vec<String>, u32> {
        let p = open(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)?;
        let mut handles: Vec<HMODULE> = vec![std::ptr::null_mut(); 512];
        let mut last = ERROR_PARTIAL_COPY;
        for _ in 0..SNAPSHOT_TRIES {
            let size = u32::try_from(std::mem::size_of_val(handles.as_slice()))
                .map_err(|_| ERROR_PARTIAL_COPY)?;
            let mut needed = 0u32;
            // SAFETY: `handles` 는 이 함수의 지역 버퍼이고 그 바이트 수를 그대로 넘긴다. 쓰인 수만큼만 읽는다.
            let ok = unsafe {
                K32EnumProcessModulesEx(
                    p.0,
                    handles.as_mut_ptr(),
                    size,
                    &mut needed,
                    LIST_MODULES_ALL,
                )
            };
            if ok == 0 {
                // SAFETY: 같은 스레드에서 바로 앞 호출의 오류를 읽는다.
                last = unsafe { GetLastError() };
                if last == ERROR_PARTIAL_COPY {
                    continue;
                }
                return Err(last);
            }
            let count = needed as usize / std::mem::size_of::<HMODULE>();
            if count > MAX_MODULES {
                return Err(ERROR_PARTIAL_COPY);
            }
            if count <= handles.len() {
                handles.truncate(count);
                let mut buf = vec![0u16; PATH_CHARS];
                return listed(handles.iter().map(|&m| module_path(&p, m, &mut buf)));
            }
            // 칸이 모자랐다 — 그 사이에 늘어난 몫까지 넉넉히 늘려 다시 묻는다.
            handles = vec![std::ptr::null_mut(); count + 64];
            last = ERROR_PARTIAL_COPY;
        }
        Err(last)
    }

    /// 모듈마다 물은 경로를 목록으로 — 그 사이에 내려간 모듈(`ERROR_INVALID_HANDLE`)만 건너뛰고, 다른 실패는 목록 전체를
    /// 실패로 낸다. 앞쪽만 담아 `Read` 로 내면 뒤쪽 모듈을 겨눈 룰이 조용히 미탐이 된다.
    pub(super) fn listed(
        paths: impl IntoIterator<Item = Result<String, u32>>,
    ) -> Result<Vec<String>, u32> {
        let mut out = Vec::new();
        for path in paths {
            match path {
                Ok(p) => out.push(p),
                Err(ERROR_INVALID_HANDLE) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    // ── 열지 않고 묻는 실행 파일 경로 (1.25.0) ───────────────────────────────────────

    use windows_sys::Wdk::System::SystemInformation::{
        NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS,
    };
    use windows_sys::Win32::Foundation::{NTSTATUS, UNICODE_STRING};
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;

    /// `SystemProcessIdInformation` — 문서에 이름이 없는 정보 갈래다(`windows-sys` 에 상수가 없다). Vista 부터 있고
    /// 작업 관리자 · Process Explorer 가 열 수 없는 프로세스의 이름을 이 길로 얻는다.
    const SYSTEM_PROCESS_ID_INFORMATION: SYSTEM_INFORMATION_CLASS = 88;
    /// 칸이 모자랐다 — 답의 `MaximumLength` 가 필요한 바이트 수다.
    const STATUS_INFO_LENGTH_MISMATCH: NTSTATUS = 0xC000_0004_u32 as i32;
    /// 처음 칸(UTF-16 글자). 거의 모든 경로가 들어간다.
    const NAME_CHARS: usize = 1024;
    /// `UNICODE_STRING` 의 길이 칸이 16비트 바이트 수라 그보다 긴 이름은 없다.
    const NAME_CHARS_MAX: usize = (u16::MAX as usize) / 2;

    /// 그 정보 갈래의 입출력 구조체(ntdll 의 `SYSTEM_PROCESS_ID_INFORMATION`).
    #[repr(C)]
    struct ProcessIdInfo {
        process_id: HANDLE,
        image_name: UNICODE_STRING,
    }

    pub(super) fn image_paths_of(pids: &[u32]) -> Vec<Image> {
        // 드라이브 문자 표는 한 번만 짓는다 — 프로세스마다 26 번 묻지 않게.
        let drives = drive_devices();
        pids.iter()
            .map(|&pid| match nt_image_name(pid) {
                Some(nt) => image_from(&nt, &drives),
                // 묻지 못했다 — 없는 pid(묻는 사이에 끝났거나 `Idle`)는 `STATUS_INVALID_CID` 다.
                None => Image::Unknown,
            })
            .collect()
    }

    /// OS 가 준 이름 하나를 [`Image`] 로. 빈 이름 · 장치 경로가 아닌 짧은 이름은 실행 파일이 없는 프로세스다. 드라이브
    /// 문자로 바꿀 수 없으면 네트워크 공유(`\Device\Mup\…`)를 UNC 로 바꿔 본다(2026-12-18).
    pub(super) fn image_from(nt: &str, drives: &[(char, String)]) -> Image {
        if !nt.starts_with('\\') {
            return Image::NoFile;
        }
        to_dos(nt, drives)
            .or_else(|| to_unc(nt))
            .map_or(Image::Unknown, Image::Path)
    }

    /// 네트워크 공유의 장치 경로를 UNC 로 — `\Device\Mup\<서버>\<공유>\<나머지>` → `\\<서버>\<공유>\<나머지>`(장치 이름의
    /// 대소문자는 가리지 않는다). 서버 · 공유 · 나머지 가운데 빈 것이 있거나, 첫 성분이 리디렉터 꼴(`;` 로 시작 — 연결한
    /// 드라이브 문자의 내부 이름)이면 `None` 이다 — 그 꼴을 UNC 로 옮기는 규칙은 재지 않았다.
    pub(super) fn to_unc(nt: &str) -> Option<String> {
        const MUP: &str = r"\Device\Mup\";
        let head = nt.get(..MUP.len())?;
        if !head.eq_ignore_ascii_case(MUP) {
            return None;
        }
        let rest = &nt[MUP.len()..];
        let mut parts = rest.splitn(3, '\\');
        let (server, share, tail) = (parts.next()?, parts.next()?, parts.next()?);
        if server.is_empty() || server.starts_with(';') || share.is_empty() || tail.is_empty() {
            return None;
        }
        Some(format!(r"\\{rest}"))
    }

    /// pid 하나의 이미지 이름. 답이 성공이면 `Some`(빈 이름일 수 있다), 묻지 못했으면 `None`.
    fn nt_image_name(pid: u32) -> Option<String> {
        let mut chars = NAME_CHARS;
        for _ in 0..3 {
            let mut buf = vec![0u16; chars];
            let mut info = ProcessIdInfo {
                process_id: pid as usize as HANDLE,
                image_name: UNICODE_STRING {
                    Length: 0,
                    MaximumLength: (buf.len() * 2) as u16,
                    Buffer: buf.as_mut_ptr(),
                },
            };
            // SAFETY: `info` 와 그것이 가리키는 `buf` 는 이 함수의 지역 값이고 호출이 끝날 때까지 산다. 넘기는 크기는
            // 구조체의 크기 그대로이고, OS 는 `MaximumLength` 바이트까지만 `buf` 에 쓴다.
            let status = unsafe {
                NtQuerySystemInformation(
                    SYSTEM_PROCESS_ID_INFORMATION,
                    (&mut info as *mut ProcessIdInfo).cast(),
                    std::mem::size_of::<ProcessIdInfo>() as u32,
                    std::ptr::null_mut(),
                )
            };
            if status == STATUS_INFO_LENGTH_MISMATCH {
                let need = info.image_name.MaximumLength as usize / 2 + 1;
                if need <= chars || need > NAME_CHARS_MAX {
                    return None;
                }
                chars = need;
                continue;
            }
            if status < 0 {
                return None;
            }
            let n = info.image_name.Length as usize / 2;
            if n > buf.len() {
                return None;
            }
            // 성공인데 빈 이름 — `System` · `Secure System` 이다([`image_from`] 이 실행 파일 없음으로 읽는다).
            return Some(String::from_utf16_lossy(&buf[..n]));
        }
        None
    }

    /// 드라이브 문자마다 그 장치 이름(`C:` → `\Device\HarddiskVolume3`). 묻지 못한 문자는 빠진다.
    fn drive_devices() -> Vec<(char, String)> {
        let mut out = Vec::new();
        for letter in b'A'..=b'Z' {
            let name = [u16::from(letter), u16::from(b':'), 0];
            let mut target = vec![0u16; NAME_CHARS];
            // SAFETY: `name` 은 NUL 로 끝나는 지역 값이고, `target` 은 `NAME_CHARS` 칸이며 그 수를 그대로 넘긴다.
            let n =
                unsafe { QueryDosDeviceW(name.as_ptr(), target.as_mut_ptr(), target.len() as u32) }
                    as usize;
            if n == 0 || n > target.len() {
                continue;
            }
            // 답은 NUL 로 나뉜 여러 줄일 수 있다 — 첫 줄이 지금 그 문자가 가리키는 장치다.
            let end = target[..n].iter().position(|&c| c == 0).unwrap_or(n);
            if end > 0 {
                out.push((char::from(letter), String::from_utf16_lossy(&target[..end])));
            }
        }
        out
    }

    /// 장치 경로를 드라이브 문자 경로로. 맞는 장치가 없으면 `None`.
    pub(super) fn to_dos(nt: &str, drives: &[(char, String)]) -> Option<String> {
        drives.iter().find_map(|(letter, dev)| {
            let head = nt.get(..dev.len())?;
            let rest = nt.get(dev.len()..)?;
            (head.eq_ignore_ascii_case(dev) && rest.starts_with('\\'))
                .then(|| format!("{letter}:{rest}"))
        })
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    /// 이 시험 프로세스는 제 실행 파일과 `ntdll.dll` 을 싣는다.
    #[test]
    fn this_process_lists_its_own_modules() {
        let Modules::Read(mods) = modules_of(std::process::id()) else {
            panic!("제 모듈을 읽지 못했다");
        };
        let me = std::env::current_exe().expect("실행 파일 경로");
        let me = me.to_string_lossy().to_lowercase();
        assert!(
            mods.iter().any(|m| m.to_lowercase() == me),
            "제 실행 파일이 목록에 없다: {mods:?}"
        );
        assert!(
            mods.iter()
                .any(|m| m.to_lowercase().ends_with("\\ntdll.dll")),
            "ntdll.dll 이 목록에 없다: {mods:?}"
        );
    }

    /// 경로가 ANSI 255바이트를 넘는 모듈이 실려도 목록을 읽는다(2026-12-19) — Toolhelp 스냅숏은 그런 모듈이 하나라도
    /// 있으면 통째로 `ERROR_MORE_DATA` 로 실패해, 1.39.1 까지는 그 프로세스가 `Refused`(모듈 목록 전체를 잃음)였다(위 `imp`
    /// 머리). 260 글자 아래 경로라 LongPathsEnabled 와 상관없이 실린다.
    #[test]
    fn a_module_with_a_long_path_does_not_hide_the_list() {
        let name = "remedy-winmods-long-path.dll";
        let base = std::env::temp_dir().join("remedy-winmods-long");
        let fill = 258usize
            .checked_sub(base.to_string_lossy().chars().count() + 2 + name.len())
            .filter(|f| (1..=240).contains(f))
            .expect("시험 폴더 자리가 너무 깊다");
        let dir = base.join("a".repeat(fill));
        let dll = dir.join(name);
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&dir).expect("시험 폴더");
        let sys = std::path::Path::new(&system_windows_dir().expect("시스템 폴더"))
            .join("System32")
            .join("version.dll");
        std::fs::copy(&sys, &dll).expect("시스템 DLL 사본");
        let path = dll.to_string_lossy().into_owned();
        assert!(path.chars().count() > 255, "경로가 짧다: {path}");
        let want = std::fs::canonicalize(&dll).ok();
        let h = imp::load_for_test(&path).expect("긴 경로의 DLL 을 싣지 못했다");
        let got = modules_of(std::process::id());
        // 이 기계의 Toolhelp 가 정말 그 모듈로 스냅숏을 실패시켰는가 — 아니면 위 답은 고친 갈래를 지나지 않은 것이다.
        let snap = imp::snapshot_error_for_test(std::process::id());
        // 파일이 있는 동안 견준다 — 지운 뒤에는 경로를 펼 수 없다.
        let found = match &got {
            Modules::Read(mods) => Some((
                want.is_some() && mods.iter().any(|m| std::fs::canonicalize(m).ok() == want),
                mods.iter()
                    .any(|m| m.to_lowercase().ends_with("\\ntdll.dll")),
            )),
            _ => None,
        };
        imp::free_for_test(h);
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(
            snap,
            Some(windows_sys::Win32::Foundation::ERROR_MORE_DATA),
            "이 기계의 Toolhelp 스냅숏이 긴 경로 모듈로 실패하지 않았다 — 고친 갈래를 재지 못했다"
        );
        let Some((long, ntdll)) = found else {
            panic!("긴 경로 모듈이 실린 제 목록을 읽지 못했다: {got:?}");
        };
        assert!(long, "긴 경로 모듈이 목록에 없다: {path} · {got:?}");
        assert!(ntdll, "ntdll.dll 이 목록에 없다: {got:?}");
    }

    /// 다시 받은 답을 고르는 규칙 — 받았으면 `Read`, 못 받았으면 끝남 · 보호 · 거부를 가른 답이다(부분 목록 · 빈 목록을
    /// `Read` 로 내지 않는다).
    #[test]
    fn a_failed_relisting_goes_to_the_classified_answer() {
        let one = || vec![String::from("a")];
        assert_eq!(
            imp::relisted(Ok(one()), || Modules::Refused),
            Modules::Read(one())
        );
        assert_eq!(imp::relisted(Err(5), || Modules::Refused), Modules::Refused);
        assert_eq!(imp::relisted(Err(5), || Modules::Gone), Modules::Gone);
    }

    /// 다시 열거한 경로를 목록으로 묶는 규칙 — 그 사이에 내려간 모듈(`ERROR_INVALID_HANDLE`)만 건너뛰고, 다른 실패는
    /// 목록 전체를 실패로 낸다(부분 목록을 `Read` 로 내지 않는다 · 그러면 `modules_of` 가 끝남 · 보호 · 거부로 가른다).
    #[test]
    fn a_relisted_module_that_failed_fails_the_whole_list() {
        use windows_sys::Win32::Foundation::{
            ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE, ERROR_PARTIAL_COPY,
        };
        let ok = |s: &str| Ok(String::from(s));
        assert_eq!(
            imp::listed([ok("a"), Err(ERROR_INVALID_HANDLE), ok("b")]),
            Ok(vec![String::from("a"), String::from("b")])
        );
        assert_eq!(
            imp::listed([ok("a"), Err(ERROR_PARTIAL_COPY), ok("b")]),
            Err(ERROR_PARTIAL_COPY)
        );
        assert_eq!(
            imp::listed([ok("a"), Err(ERROR_ACCESS_DENIED)]),
            Err(ERROR_ACCESS_DENIED)
        );
    }

    /// 없는 pid 는 거부가 아니라 *끝남* 이다 — 거부로 세면 열거 뒤에 끝난 프로세스가 회차를 관측
    /// 불완전으로 만든다. Windows 의 pid 는 4 의 배수라 4 로 나누어떨어지지 않는 큰 값은 쓰이지 않는다.
    #[test]
    fn a_missing_pid_is_gone() {
        assert_eq!(modules_of(0xFFFF_FFF1), Modules::Gone);
    }

    /// 열지 않고 물은 제 경로가 `current_exe` 와 같다 — 장치 경로를 드라이브 문자로 바꾸는 길까지 재는 셈이다.
    #[test]
    fn this_process_image_path_without_opening() {
        let got = image_paths_of(&[std::process::id()]);
        let me = std::env::current_exe().expect("실행 파일 경로");
        assert_eq!(got.len(), 1);
        let Image::Path(path) = &got[0] else {
            panic!("제 경로를 묻지 못했다: {:?}", got[0]);
        };
        assert!(
            path.eq_ignore_ascii_case(&me.to_string_lossy()),
            "{path} ≠ {}",
            me.display()
        );
    }

    /// 없는 pid · `Idle` 은 *모른다* 이고, `System` 은 *실행 파일이 없다* 다 — 거부로 셀 프로세스가 아니다.
    #[test]
    fn missing_idle_and_system() {
        assert_eq!(
            image_paths_of(&[0xFFFF_FFF1, 0, 4]),
            vec![Image::Unknown, Image::Unknown, Image::NoFile]
        );
    }

    /// OS 의 답 하나를 읽는 규칙 — 빈 이름 · 짧은 이름은 실행 파일 없음, 장치 경로는 드라이브 문자로, 바꿀 수 없는
    /// 장치 경로는 모름(2026-11-19 실측한 답의 꼴 그대로).
    #[test]
    fn os_answers_turn_into_images() {
        let drives = vec![('C', String::from(r"\Device\HarddiskVolume3"))];
        for minimal in [
            "",
            "Registry",
            "MemCompression",
            "vmmemWSL",
            "Secure System",
        ] {
            assert_eq!(
                imp::image_from(minimal, &drives),
                Image::NoFile,
                "{minimal:?}"
            );
        }
        assert_eq!(
            imp::image_from(
                r"\Device\HarddiskVolume3\Windows\System32\vmwp.exe",
                &drives
            ),
            Image::Path(String::from(r"C:\Windows\System32\vmwp.exe"))
        );
        // 네트워크 공유는 UNC 로(2026-12-18) — 드라이브 문자로 바꿀 수 없는 다른 장치는 지금처럼 모름이다.
        assert_eq!(
            imp::image_from(r"\Device\Mup\server\share\php-cgi.exe", &drives),
            Image::Path(String::from(r"\\server\share\php-cgi.exe"))
        );
        assert_eq!(
            imp::image_from(r"\Device\HarddiskVolume9\x.exe", &drives),
            Image::Unknown
        );
    }

    /// 네트워크 공유의 장치 경로 → UNC. 서버 · 공유 · 나머지가 모두 있어야 하고, 리디렉터 꼴(`;` 로 여는 첫 성분)은
    /// 옮기지 않는다.
    #[test]
    fn network_share_paths_turn_into_unc() {
        assert_eq!(
            imp::to_unc(r"\Device\Mup\server\share\dir\x.exe").as_deref(),
            Some(r"\\server\share\dir\x.exe")
        );
        assert_eq!(
            imp::to_unc(r"\device\mup\srv\s$\x.exe").as_deref(),
            Some(r"\\srv\s$\x.exe")
        );
        for not in [
            r"\Device\Mup\server\share",
            r"\Device\Mup\server\share\",
            r"\Device\Mup\server",
            r"\Device\Mup\\share\x.exe",
            r"\Device\Mup\;LanmanRedirector\;Z:0000000000012345\server\share\x.exe",
            r"\Device\HarddiskVolume3\x.exe",
            r"\Device\Mupx\server\share\x.exe",
        ] {
            assert_eq!(imp::to_unc(not), None, "{not}");
        }
    }

    /// 장치 경로 → 드라이브 문자. 장치 이름의 대소문자는 가리지 않고, 장치 이름 바로 뒤가 `\` 일 때만이다
    /// (`HarddiskVolume3` 가 `HarddiskVolume30` 의 앞부분으로 맞지 않게).
    #[test]
    fn device_paths_turn_into_drive_letters() {
        let drives = vec![
            ('C', String::from(r"\Device\HarddiskVolume3")),
            ('D', String::from(r"\Device\HarddiskVolume30")),
        ];
        assert_eq!(
            imp::to_dos(
                r"\Device\HarddiskVolume3\Windows\System32\csrss.exe",
                &drives
            )
            .as_deref(),
            Some(r"C:\Windows\System32\csrss.exe")
        );
        assert_eq!(
            imp::to_dos(r"\device\harddiskvolume30\web\nginx.exe", &drives).as_deref(),
            Some(r"D:\web\nginx.exe")
        );
        // 드라이브 문자로는 바꾸지 않는다 — 공유는 [`imp::to_unc`] 의 몫이다.
        assert_eq!(
            imp::to_dos(r"\Device\Mup\server\share\x.exe", &drives),
            None
        );
        assert_eq!(imp::to_dos(r"\Device\HarddiskVolume3", &drives), None);
    }

    /// 진단용(기본으로 돌지 않는다) — `REMEDY_TEST_PIDS`(쉼표로 나눈 pid)마다 열지 않고 물은 경로를 적는다. 관리자로도
    /// 열 수 없는 프로세스가 경로를 얻는지 이 기계에서 볼 때 쓴다.
    #[test]
    #[ignore]
    fn print_image_paths_of_given_pids() {
        let pids: Vec<u32> = std::env::var("REMEDY_TEST_PIDS")
            .unwrap_or_default()
            .split(',')
            .filter_map(|s| s.trim().parse().ok())
            .collect();
        for (pid, image) in pids.iter().zip(image_paths_of(&pids)) {
            let shown = match image {
                Image::Path(path) => path,
                Image::NoFile => String::from("(실행 파일 없음)"),
                Image::Unknown => String::from("(모름)"),
            };
            println!("{pid}\t{shown}");
        }
    }

    /// `Idle`(pid 0) 도 끝남이다(랩 VM 실측과 같다).
    #[test]
    fn the_idle_process_is_gone() {
        assert_eq!(modules_of(0), Modules::Gone);
    }

    /// OS 가 알려 준 시스템 폴더는 절대 경로이고 그 아래 `System32\kernel32.dll` 이 있다.
    #[test]
    fn the_system_folder_comes_from_the_os() {
        let root = system_windows_dir().expect("시스템 폴더를 묻지 못했다");
        let path = std::path::Path::new(&root);
        assert!(path.is_absolute(), "절대 경로가 아니다: {root}");
        assert!(
            path.join("System32").join("kernel32.dll").is_file(),
            "{root} 아래에 System32\\kernel32.dll 이 없다"
        );
    }

    /// DLL 을 찾는 자리를 System32 로 좁히는 호출이 성공한다 — 실행 파일의 `main` 이 맨 먼저 부르는 그 호출이다.
    #[test]
    fn dll_search_can_be_restricted_to_system32() {
        assert!(restrict_dll_search_to_system32());
    }
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;

    /// Windows 밖에서 불리면 빈 목록이 아니라 *읽지 못했다* 로 말한다.
    #[test]
    fn outside_windows_it_says_refused() {
        assert_eq!(modules_of(std::process::id()), Modules::Refused);
    }

    /// Windows 밖에서는 실행 파일을 묻지 않는다 — *실행 파일 없음* 이 아니라 *모른다* 로 답한다.
    #[test]
    fn outside_windows_image_is_unknown() {
        assert_eq!(
            image_paths_of(&[1, 2]),
            vec![Image::Unknown, Image::Unknown]
        );
    }

    /// Windows 밖에서는 다시 열지 않는다 — 거절(1223)이 아닌 오류로 답한다.
    #[test]
    fn outside_windows_relaunch_is_not_attempted() {
        let here = std::path::Path::new(".");
        assert_eq!(relaunch_elevated(here, here), Err(0));
    }

    /// Windows 밖에는 시스템 폴더가 없고, DLL 을 찾는 자리를 좁힐 일도 없다(늘 참).
    #[test]
    fn outside_windows_there_is_no_system_folder_and_nothing_to_restrict() {
        assert_eq!(system_windows_dir(), None);
        assert!(restrict_dll_search_to_system32());
    }
}
