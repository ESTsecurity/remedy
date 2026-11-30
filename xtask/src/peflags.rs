//! 배포 실행 파일이 시작할 때 싣는 DLL 을 **System32 에서만** 찾도록 선언돼 있는가 — 로드 구성의
//! `DependentLoadFlags` 에 `LOAD_LIBRARY_SEARCH_SYSTEM32`(0x800)가 섰는지 본다. 선언은 두 실행 파일의
//! `build.rs`(`/DEPENDENTLOADFLAG:0x800`)가 하고, 개발 빌드는 각 크레이트의 시험이 같은 칸을 본다.
//!
//! **std 만으로 읽는다** — 시험의 판독과 같은 칸을 같은 방식으로 읽어, 둘이 다른 것을 보지 않게 한다. `static` 처럼
//! 지은 산출물이 있어야 해 `all` 에 넣지 않는다. 하나라도 그 값이 없으면 실패(종료 1)다.

use std::path::Path;

/// 데이터 디렉터리에서 로드 구성의 자리.
const LOAD_CONFIG: usize = 10;
/// `LOAD_LIBRARY_SEARCH_SYSTEM32`.
const SYSTEM32_ONLY: u16 = 0x800;

fn u16_at(b: &[u8], o: usize) -> Option<usize> {
    Some(usize::from(u16::from_le_bytes(
        b.get(o..o.checked_add(2)?)?.try_into().ok()?,
    )))
}

fn u32_at(b: &[u8], o: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?) as usize)
}

/// 로드 구성의 `DependentLoadFlags`. 로드 구성이 없거나 그 칸까지 닿지 않으면 `Ok(None)`, PE 가 아니면 `Err`.
pub fn dependent_load_flags(b: &[u8]) -> Result<Option<u16>, String> {
    let bad = || "PE 실행 파일이 아니거나 머리가 잘렸다".to_string();
    if b.get(..2) != Some(b"MZ".as_slice()) {
        return Err(bad());
    }
    let pe = u32_at(b, 0x3C).ok_or_else(bad)?;
    if b.get(pe..pe.saturating_add(4)) != Some(b"PE\0\0".as_slice()) {
        return Err(bad());
    }
    let sections = u16_at(b, pe + 6).ok_or_else(bad)?;
    let opt_size = u16_at(b, pe + 20).ok_or_else(bad)?;
    let opt = pe + 24;
    // PE32+(64비트)와 PE32 는 데이터 디렉터리의 자리와 로드 구성 안 칸의 자리가 다르다.
    let (count_at, dirs_at, field) = match u16_at(b, opt).ok_or_else(bad)? {
        0x20B => (108, 112, 0x4E),
        0x10B => (92, 96, 0x36),
        _ => return Err(bad()),
    };
    if u32_at(b, opt + count_at).ok_or_else(bad)? <= LOAD_CONFIG {
        return Ok(None);
    }
    let rva = u32_at(b, opt + dirs_at + LOAD_CONFIG * 8).ok_or_else(bad)?;
    if rva == 0 {
        return Ok(None);
    }
    let table = opt + opt_size;
    let off = (0..sections)
        .find_map(|i| {
            let s = table + 40 * i;
            let (vs, va) = (u32_at(b, s + 8)?, u32_at(b, s + 12)?);
            let (raw, ptr) = (u32_at(b, s + 16)?, u32_at(b, s + 20)?);
            (va..va.checked_add(vs.max(raw))?)
                .contains(&rva)
                .then(|| rva - va + ptr)
        })
        .ok_or("로드 구성이 어느 구역에도 없다")?;
    if u32_at(b, off).ok_or_else(bad)? < field + 2 {
        return Ok(None);
    }
    let flags = u16_at(b, off + field).ok_or_else(bad)?;
    Ok(Some(flags as u16))
}

pub fn run(paths: &[String]) -> Result<(), String> {
    if paths.is_empty() {
        return Err(
            "검사할 실행 파일을 지정할 것: cargo xtask pe-flags <실행 파일>...\n\
             예: cargo xtask pe-flags target/x86_64-pc-windows-msvc/release/remedy.exe \
             target/x86_64-pc-windows-msvc/release/remedy-net.exe"
                .to_string(),
        );
    }
    let mut bad = Vec::new();
    for p in paths {
        let data = std::fs::read(Path::new(p)).map_err(|e| format!("{p}: {e}"))?;
        match dependent_load_flags(&data).map_err(|e| format!("{p}: {e}"))? {
            Some(f) if f & SYSTEM32_ONLY == SYSTEM32_ONLY => {
                println!("{p} — DependentLoadFlags {f:#06x} (System32 에서만)");
            }
            Some(f) => {
                println!("{p} — DependentLoadFlags {f:#06x} <-- 0x0800 이 없다");
                bad.push(p.clone());
            }
            None => {
                println!("{p} — 로드 구성에 DependentLoadFlags 칸이 없다");
                bad.push(p.clone());
            }
        }
    }
    if bad.is_empty() {
        println!(
            "pe-flags OK — {}개 모두 System32 에서만 싣는다고 선언했다",
            paths.len()
        );
        Ok(())
    } else {
        Err(format!(
            "시작할 때 싣는 DLL 을 System32 에서만 찾는 선언(0x0800)이 없다 {}건: {} — 그 실행 파일의 \
             build.rs 가 MSVC 링크에 /DEPENDENTLOADFLAG:0x800 을 넘기는지 볼 것",
            bad.len(),
            bad.join(", ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PE 가 아닌 바이트는 오류다 — `None`(칸 없음)으로 접히지 않는다.
    #[test]
    fn non_pe_bytes_are_an_error() {
        assert!(dependent_load_flags(b"").is_err());
        assert!(dependent_load_flags(b"MZ").is_err());
        assert!(dependent_load_flags(&[0u8; 512]).is_err());
    }

    /// 이 기계의 Windows 실행 파일(이 시험 자신)을 읽는다 — 칸을 끝까지 따라가 값 하나를 낸다.
    #[cfg(all(windows, target_env = "msvc"))]
    #[test]
    fn reads_the_field_of_a_real_executable() {
        let me = std::env::current_exe().expect("실행 파일 경로");
        let data = std::fs::read(&me).expect("실행 파일");
        assert!(
            dependent_load_flags(&data).expect("PE").is_some(),
            "{} 의 로드 구성에서 칸을 읽지 못했다",
            me.display()
        );
    }
}
