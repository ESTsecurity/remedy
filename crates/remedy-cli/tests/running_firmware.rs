//! 이 기계의 펌웨어 — **이 기계에서** 실제로 읽는가 (코어 1.31.0 · H2).
//!
//! 수집기의 단위 시험(`remedy-collect` 의 `firmware.rs`)은 가짜 파일 시스템 위에서 돈다. 엔진 하네스
//! (`testbed/harness/linux/verify-linux.sh` 의 FW1)는 컨테이너 안에서 돌아 `/sys/firmware` 가 가려진다(Docker 기본) —
//! efivars 의 갈래는 그 하네스의 FW4 · FW5 가 UEFI 가상 머신 안에서 잰다.
//! **이 시험은 가리지 않은 자리**다 — CI 리눅스 잡의 `cargo test` 는 러너 호스트에서 돈다.
//!
//! 기대값은 그 자리에서 정한다 — DMI 칸은 `/sys/class/dmi/id` 의 파일을 이 시험이 직접 읽어(끝 줄바꿈 하나를 떼고 ·
//! 없으면 `""`), 부팅 방식은 `/sys/firmware/efi` · `acpi` · `dmi` 가 있는지로. 네트워크 부팅은 `efibootmgr -v` 가
//! 있으면 그 출력과 대 본다 — 다음 부팅의 항목과 부팅 순서의 켜진(`*`) 항목의 장치 경로에 `MAC(` · `IPv4(` · `IPv6(` ·
//! `Uri(` 가 있으면 수집기도 `yes`, 없으면 수집기는 `yes` 가 아니다(BBS · iSCSI 등 수집기가 따로 가르는 마디가 보이면
//! 제외). 없으면 값이 닫힌 셋에 드는지만 본다. DMI 가 없는 자리(WSL2 · 그 위 컨테이너)에서는 0건 · 거부 0 이어야 한다.
//! efibootmgr 는 항목의 범주를 보이지 않는다 — 앱 범주의 켜진 네트워크 항목이 순서에 있는 기계(드물다)에서는 이 대조가
//! 거짓으로 실패한다.
//!
//! # 통과가 말하지 않는 것
//!
//! `cargo test` 는 통과한 시험의 출력을 버린다 — 초록 기록으로는 어느 갈래(DMI 있음 · 없음 · efibootmgr 대조 · 아님)를
//! 돌았는지 읽을 수 없다. 거둔 값은 엔진 하네스 FW1 · FW4 · FW5 가 기록에 남긴다.
//!
//! # root 가 필요한가
//!
//! DMI 칸 일곱은 0444, efivars 는 0644 다(랩 VM · QEMU + OVMF 실측 2026-12-03 — root 가 아닌 사용자의 efivars 읽기는
//! 커널이 속도만 제한한다). 이 시험은 개발 빌드의 `REMEDY_ELEVATION=yes` 로 관리자 문만 넘기고 **도는 사용자 그대로**
//! 읽는다(`running_kernel.rs` 와 같다).
#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::Command;

const EXE: &str = env!("CARGO_BIN_EXE_remedy");
const DMI: &str = "/sys/class/dmi/id";

fn rule() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testbed/harness/linux/firmware-plugin.yaml")
}

fn work() -> PathBuf {
    let d = std::env::temp_dir().join("remedy-cli-running-firmware");
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("작업 폴더");
    d
}

/// 개발 빌드를 관리자 문만 넘겨 부른다 — 도는 사용자는 그대로다.
fn remedy(args: &[&str]) -> (i32, String) {
    let out = Command::new(EXE)
        .args(args)
        .env("REMEDY_ELEVATION", "yes")
        .env("REMEDY_LANG", "ko")
        .output()
        .unwrap_or_else(|e| panic!("{EXE} 실행 실패: {e}"));
    (
        out.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// DMI 칸 — 값 뒤의 줄바꿈 하나를 뗀다. 없으면 빈 문자열(그 밖의 오류는 실패).
fn dmi(name: &str) -> String {
    let path = format!("{DMI}/{name}");
    match std::fs::read(&path) {
        Ok(b) => {
            let s = String::from_utf8_lossy(&b).to_string();
            s.strip_suffix('\n').unwrap_or(&s).to_string()
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => panic!("{path}: {e}"),
    }
}

/// `efibootmgr -v` 로 본 다음 부팅(`BootNext` — 켜짐과 상관없이)과 부팅 순서의 켜진(`*`) 항목 — (네트워크 마디가
/// 있는가, 수집기가 따로 가르는 마디가 있는가). 장치 경로는 설명 뒤의 탭 다음 칸이다(설명에 `MAC:` 가 든다).
/// 명령이 없거나 실패하면 `None`.
fn efibootmgr_network() -> Option<(bool, bool)> {
    let o = Command::new("efibootmgr").arg("-v").output().ok()?;
    if !o.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&o.stdout).to_string();
    // (번호, BootNext 인가)
    let mut ids: Vec<(String, bool)> = text
        .lines()
        .filter_map(|l| l.strip_prefix("BootNext:"))
        .map(|s| (s.trim().to_uppercase(), true))
        .collect();
    ids.extend(
        text.lines()
            .find_map(|l| l.strip_prefix("BootOrder:"))?
            .split(',')
            .map(|s| s.trim().to_uppercase())
            .filter(|s| !s.is_empty())
            .map(|s| (s, false)),
    );
    let paths: Vec<&str> = ids
        .iter()
        .flat_map(|(id, next)| {
            text.lines().filter_map(move |l| {
                let rest = l.strip_prefix(&format!("Boot{id}"))?;
                let rest = match rest.strip_prefix('*') {
                    Some(r) => r,
                    None if *next => rest,
                    None => return None,
                };
                Some(rest.split_once('\t').map_or(rest, |(_, path)| path))
            })
        })
        .collect();
    let has = |needles: &[&str]| paths.iter().any(|p| needles.iter().any(|n| p.contains(n)));
    Some((
        has(&["MAC(", "IPv4(", "IPv6(", "Uri("]),
        // BBS 의 장치 종류 · iSCSI · InfiniBand · Wi-Fi · 글로 풀지 못한 메시징 마디(`Msg(`).
        has(&["BBS(", "iSCSI(", "Infiniband(", "Wi-Fi(", "Msg("]),
    ))
}

#[test]
fn the_firmware_here_is_read_as_the_kernel_shows_it() {
    let w = work();
    let rule = rule().display().to_string();
    let a = w.join("artifacts.json");
    let (code, text) = remedy(&[
        "collect",
        "--plugin",
        &rule,
        "--out",
        &a.display().to_string(),
    ]);
    assert_eq!(code, 0, "collect\n{text}");
    let bytes = std::fs::read(&a).unwrap_or_else(|e| panic!("{}: {e}\n{text}", a.display()));
    let env: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    let scope = &env["scope"];
    assert_eq!(scope["denied_dirs"], 0, "{scope}");
    assert_eq!(scope["truncated"], false, "{scope}");
    let records = env["firmware"].as_array().expect("firmware 배열");

    if !Path::new(DMI).exists() {
        assert!(records.is_empty(), "DMI 가 없는데 담았다: {records:?}");
        return;
    }
    assert_eq!(records.len(), 1, "{records:?}");
    let r = &records[0];
    for (field, name) in [
        ("vendor", "bios_vendor"),
        ("version", "bios_version"),
        ("date", "bios_date"),
        ("board_vendor", "board_vendor"),
        ("board_name", "board_name"),
        ("system_vendor", "sys_vendor"),
        ("product_name", "product_name"),
    ] {
        assert_eq!(r[field], dmi(name).as_str(), "{field}: {r}");
    }
    let seen = |p: &str| Path::new(p).exists();
    let mode = if seen("/sys/firmware/efi") {
        "uefi"
    } else if seen("/sys/firmware/acpi") || seen("/sys/firmware/dmi") {
        "bios"
    } else {
        "unknown"
    };
    assert_eq!(r["boot_mode"], mode, "{r}");
    let net = r["network_boot"].as_str().unwrap_or_default();
    assert!(["yes", "no", "unknown"].contains(&net), "{r}");
    if mode != "uefi" {
        assert_eq!(net, "unknown", "{r}");
    } else if let Some((network, other)) = efibootmgr_network() {
        // efibootmgr 가 켜진 네트워크 항목을 보면 수집기도 `yes` 여야 한다. 보지 못하면 수집기는 `no` 이거나 — 공급사
        // 고유 경로 · 빈 순서처럼 확신하지 못하면 — `unknown` 이고, `yes` 는 수집기가 따로 가르는 마디가 있을 때뿐이다.
        if network {
            assert_eq!(
                net, "yes",
                "efibootmgr -v 는 켜진 네트워크 항목을 본다: {r}"
            );
        } else {
            assert!(
                net != "yes" || other,
                "efibootmgr -v 는 켜진 네트워크 항목을 보지 못한다: {r}"
            );
        }
    }
}
