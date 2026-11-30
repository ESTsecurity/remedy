//! 지은 `remedy` 실행 파일이 시작할 때 싣는 DLL 을 **System32 에서만** 찾도록 선언돼 있는가 — 로드 구성의
//! `DependentLoadFlags` 에 `LOAD_LIBRARY_SEARCH_SYSTEM32`(0x800)가 섰는지 PE 를 읽어 본다(선언은 `build.rs`).
//!
//! 이 시험은 개발 빌드를 본다. 배포 빌드도 같은 `build.rs` 를 거치고, 배포 산출물 자체는 `cargo xtask pe-flags`
//! 가 같은 칸을 읽어 본다. 동반 모듈은 `remedy-net` 의 `tests/cli.rs` 가 같은 것을 본다.

/// 로드 구성의 `DependentLoadFlags` — std 로만 PE 를 읽는다(칸의 자리는 PE 형식 그대로).
#[cfg(all(windows, target_env = "msvc"))]
fn dependent_load_flags(exe: &str) -> u16 {
    let b = std::fs::read(exe).expect("실행 파일을 읽지 못했다");
    let u16_at = |o: usize| usize::from(u16::from_le_bytes([b[o], b[o + 1]]));
    let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().expect("4바이트")) as usize;
    let pe = u32_at(0x3C);
    assert_eq!(&b[pe..pe + 4], b"PE\0\0", "PE 머리가 아니다");
    let (sections, opt_size, opt) = (u16_at(pe + 6), u16_at(pe + 20), pe + 24);
    let plus = u16_at(opt) == 0x20B;
    // 데이터 디렉터리의 10번이 로드 구성이다.
    let rva = u32_at(opt + if plus { 112 } else { 96 } + 10 * 8);
    assert_ne!(rva, 0, "로드 구성이 없다");
    let off = (0..sections)
        .map(|i| opt + opt_size + 40 * i)
        .find_map(|s| {
            let (vs, va, raw, ptr) = (
                u32_at(s + 8),
                u32_at(s + 12),
                u32_at(s + 16),
                u32_at(s + 20),
            );
            (va..va + vs.max(raw))
                .contains(&rva)
                .then(|| rva - va + ptr)
        })
        .expect("로드 구성이 어느 구역에도 없다");
    let field = if plus { 0x4E } else { 0x36 };
    assert!(
        u32_at(off) >= field + 2,
        "로드 구성에 DependentLoadFlags 칸이 없다"
    );
    u16::from_le_bytes([b[off + field], b[off + field + 1]])
}

#[cfg(all(windows, target_env = "msvc"))]
#[test]
fn dll_search_is_declared_system32_only() {
    let flags = dependent_load_flags(env!("CARGO_BIN_EXE_remedy"));
    assert_eq!(
        flags & 0x800,
        0x800,
        "DependentLoadFlags = {flags:#06x} — 0x800(System32 에서만)이 서야 한다"
    );
}
