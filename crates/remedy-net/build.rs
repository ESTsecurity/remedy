//! Windows 실행 파일이 시작할 때 싣는 DLL 을 **System32 에서만** 찾게 링크 때 선언한다 — 본체
//! (`remedy-cli/build.rs`)와 같은 줄이다(`/DEPENDENTLOADFLAG:0x800` · `LOAD_LIBRARY_SEARCH_SYSTEM32`). 실행 중에
//! 싣는 DLL 은 `main` 첫 줄이 같은 범위로 좁힌다.
//!
//! `-bins` 로만 걸고, 빌드 스크립트는 호스트에서 돌므로 대상의 값(`CARGO_CFG_TARGET_ENV`)을 본다. 지은 실행 파일에
//! 그 값이 섰는지는 시험(`tests/cli.rs`)과 `cargo xtask pe-flags` 가 본다.

fn main() {
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
