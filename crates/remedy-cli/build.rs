//! 빌드 타깃을 바이너리에 새긴다. 그리고 Windows 실행 파일이 시작할 때 싣는 DLL 을 어디서 찾는지 링크 때
//! 선언한다.
//!
//! 32비트 빌드가 64비트 OS에서 도는 상황(WOW64)을 사람이 눈으로 구분할 수 있어야
//! 한다 — 설계-02 §4의 리다이렉션 문제는 어느 비트로 빌드되었는지 모르면 진단할 수
//! 없다.
//!
//! # 시작할 때 싣는 DLL 은 System32 에서만
//!
//! `/DEPENDENTLOADFLAG:0x800`(`LOAD_LIBRARY_SEARCH_SYSTEM32`)을 실행 파일의 로드 구성에 적는다 — 정적 임포트의
//! DLL 을 OS 가 System32 에서만 찾는다. 실행 중에 싣는 DLL 은 `main` 첫 줄이 같은 범위로 좁힌다
//! (`remedy_core::platform::restrict_dll_search_to_system32`). 동반 모듈(`remedy-net/build.rs`)도 같은 줄을 둔다.
//!
//! - **`-bins` 로만 건다** — 시험 · 다른 크레이트의 링크에는 걸리지 않는다. 설정 파일의 `rustflags` 와 달리
//!   `RUSTFLAGS` 환경변수에 덮이지 않는다.
//! - 빌드 스크립트는 호스트에서 돌므로 `cfg!` 가 아니라 **대상**의 값(`CARGO_CFG_TARGET_ENV`)을 본다 — 이 인자는
//!   MSVC 링커의 것이다.
//! - 지은 실행 파일에 그 값이 섰는지는 시험(`tests/pe_flags.rs`)과 `cargo xtask pe-flags` 가 본다.

fn main() {
    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_string());
    println!("cargo:rustc-env=REMEDY_TARGET={target}");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
    windows_resources();
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=res/remedy.ico");
}

/// Windows 실행 파일의 아이콘(로고의 다크 아이콘 · 16 ~ 256)과 버전 정보 — 목표 remedy_첫인상 E6 · F2. 빌드 의존
/// `winresource` 는 Windows 호스트에서만 있다(Cargo.toml). 버전 정보의 글은 영문으로만 적는다 — rc.exe 가 리소스
/// 스크립트를 코드 페이지로 읽어 한글이 깨질 수 있다. 리소스를 묶지 못하면 빌드를 멈춘다(아이콘 없는 실행 파일을
/// 조용히 내지 않는다).
#[cfg(windows)]
fn windows_resources() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon("res/remedy.ico");
    res.set("ProductName", "ESTsecurity remedy");
    res.set("FileDescription", "ESTsecurity Dedicated Cleaner (remedy)");
    res.set("CompanyName", "ESTsecurity");
    res.set("OriginalFilename", "remedy.exe");
    if let Err(e) = res.compile() {
        panic!("Windows 리소스(아이콘 · 버전 정보)를 묶지 못했다 — Windows SDK 의 rc.exe 가 필요하다: {e}");
    }
}

#[cfg(not(windows))]
fn windows_resources() {}
