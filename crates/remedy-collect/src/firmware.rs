//! 이 기계의 펌웨어 (Linux · `/sys/class/dmi/id` · `/sys/firmware/efi/efivars` · 코어 1.31.0).
//!
//! # 왜 여기서 보는가
//!
//! 펌웨어 결함(EDK II 네트워크 부팅 드라이버 · CVE-2026-97631 — 이슈 #212)은 OS 의 패키지로 가릴 수 없다. 고친 판은
//! 제조사가 **보드마다** 내고, 점검은 이 기계의 공급사 · 보드 · 판을 그 표와 견줘야 한다. 커널이 SMBIOS 를 읽어
//! `/sys/class/dmi/id` 에 칸마다 파일로 낸다. 부팅 방식과 UEFI 부팅 항목은 `/sys/firmware/efi` 가 낸다.
//!
//! | 칸 | 자리 | 값 |
//! |---|---|---|
//! | `vendor` · `version` · `date` | `bios_vendor` · `bios_version` · `bios_date` | 원문 — 펌웨어가 내지 않은 칸(파일이 없다)은 `""` |
//! | `board_vendor` · `board_name` | `board_vendor` · `board_name` | 같다 — QEMU 의 OVMF 는 내지 않는다(실측) |
//! | `system_vendor` · `product_name` | `sys_vendor` · `product_name` | 같다 |
//! | `boot_mode` | `/sys/firmware/efi` 가 있으면 `uefi` | 없고 `/sys/firmware` 의 `acpi` · `dmi` 가 보이면 `bios` · 그 밖은 `unknown` |
//! | `network_boot` | `BootNext` · `BootOrder` → `Boot####` | 쓰는 항목의 장치 경로에 네트워크 마디가 있으면 `yes` · 쓰는 항목이 하나 이상이고 모두 가렸는데 없으면 `no` · 그 밖은 `unknown` |
//!
//! DMI 파일은 값 뒤에 줄바꿈 하나를 더 담는다(랩 VM 실측 — `6.00\n`) — [`kernel::read_value`] 가 그 **하나만** 뗀다.
//! 빈 칸은 줄바꿈뿐이라 `""` 다(`product_family` 실측).
//!
//! # 못 읽으면
//!
//! **DMI 폴더가 없으면 0건이고 거부가 아니다** — WSL2 와 그 위의 컨테이너에는 없다(실측). 없는 것이 정상인 자리를
//! 거부로 세면 이 subject 를 선언한 룰은 그런 자리에서 늘 6 이 되고 제조사 표로 0 을 낼 수 없다(2026-12-03 결정).
//! 룰이 *"펌웨어를 읽지 못했다"* 를 확인 필요 줄로 받는다. 폴더가 있는데 칸 파일이 열리지 않으면 **거부**이고 레코드를
//! 담지 않는다 — 빈 칸은 *"펌웨어가 내지 않았다"* 로 읽힌다.
//!
//! **부팅 두 칸은 거부로 세지 않는다** — 읽지 못하면 `unknown` 이다. Docker 는 `/sys/firmware` 를 빈 tmpfs 로 가리고
//! (실측), efivarfs 가 붙지 않은 기계는 `efivars` 가 빈 폴더다. 그런 자리에서도 DMI 칸으로 판정하는 룰이 서야 한다.
//! `BootOrder` 가 없으면 `unknown` 이다 — 붙지 않은 efivarfs 와 가를 수 없다.
//!
//! # 장치 경로
//!
//! `Boot####` 의 값은 `EFI_LOAD_OPTION` 이다 — 속성(u32) · 장치 경로 길이(u16) · 설명(UTF-16 · 0 으로 끝) · 장치 경로.
//! efivars 파일은 그 앞에 변수 속성 4바이트를 더 담는다. 장치 경로의 마디는 종류(u8) · 하위 종류(u8) · 길이(u16)이고
//! 끝 마디(`7F FF`)로 끝난다. **네트워크 마디**는 메시징(`03`)의 MAC(`0B`) · IPv4(`0C`) · IPv6(`0D`) · URI(`18`) ·
//! iSCSI(`13`) · InfiniBand(`09`) · Wi-Fi(`1C`) · NVMe-oF(`22`)다 — 부팅 때 펌웨어의 네트워크 스택이 돈다. QEMU + OVMF 의
//! PXEv4 · PXEv6 · HTTPv4 · HTTPv6 항목이 모두 MAC 마디를 담았다(실측). 옛 BIOS 부팅 장치(BBS) 마디는 장치 종류가 내장
//! 네트워크 · BEV 면 네트워크다.
//!
//! **쓰는 항목**은 순서의 항목 가운데 켜졌고(`ACTIVE`) 부팅 범주인 것이다 — 꺼진 항목과 앱 범주(OVMF 의 UiApp)는 부팅
//! 관리자가 평소 부팅에서 건너뛰므로 경로를 읽지 않는다. 다음 한 번만 쓰는 `BootNext` 는 켜짐 · 범주와 상관없이 부팅되므로
//! 늘 읽는다.
//!
//! **`no` 는 확신할 때만 낸다.** 길이가 어긋나거나 끝 마디가 없는 항목, 네트워크 마디 없이 뜻을 모르는 마디(공급사 고유
//! 마디 · 명세가 정하지 않은 종류 · 모르는 BBS 장치 종류)를 담은 항목은 *모름* 이다 — 네트워크 카드를 공급사 마디 하나로
//! 적는 펌웨어가 있다. 빈 순서 · 쓰는 항목이 하나도 없는 순서도 *모름* 이다(펌웨어가 플랫폼 기본 부팅으로 넘어간다). 다른
//! 항목에서 `yes` 가 나오지 않으면 `unknown` 이다.
//!
//! **이 값이 말하지 않는 것** — 짧은 꼴 경로(`HD(..)/File(..)` 만)는 그 디스크가 어디 있는지 담지 않아, iSCSI 로 붙은
//! 디스크여도 `no` 다. 펌웨어가 부팅마다 네트워크 항목을 다시 만드는 기계(OVMF 등)에서 항목을 *지운* 직후는 `no` 지만
//! 다음 부팅에 돌아올 수 있다 — 끄는 것은 펌웨어 설정에서 한다.
//!
//! # 하지 않는 것
//!
//! 쓰기 · efivarfs 붙이기 · 모듈 싣기 · 폴더 걷기. 이름을 아는 파일만 [`FsRead`] 로 연다. 일련번호 · UUID 칸
//! (`product_serial` 등 · 0400)은 읽지 않는다. 부팅 항목의 설명(`UEFI PXEv4 (MAC:…)` — MAC 주소가 든다)은 담지 않는다.
//!
//! 이 값은 **이 엔진을 돌리는 기계**의 것이다 — 컨테이너 안에서 돌면 호스트의 DMI 가 보인다(가리지 않았다면).

use crate::kernel::read_value;
use remedy_artifacts::{CollectError, FirmwareRecord, Harvest, Scope};
use remedy_platform::read::{FsRead, Seen};
use remedy_sdk::catalog::Platform;

/// 커널이 SMBIOS 를 칸마다 내는 자리(`/sys/devices/virtual/dmi/id` 로 가는 링크).
const DMI: &str = "/sys/class/dmi/id";
/// 레코드의 앞 일곱 칸 — 이 차례로 담는다.
const DMI_FIELDS: [&str; 7] = [
    "bios_vendor",
    "bios_version",
    "bios_date",
    "board_vendor",
    "board_name",
    "sys_vendor",
    "product_name",
];
/// UEFI 로 부팅했으면 커널이 낸다.
const EFI: &str = "/sys/firmware/efi";
/// `/sys/firmware` 가 가려지지 않았다는 표지 — 옛 BIOS 기계도 이 둘을 낸다(랩 VM 실측). 컨테이너는 둘 다 없다.
const FIRMWARE_SEEN: [&str; 2] = ["/sys/firmware/acpi", "/sys/firmware/dmi"];
/// UEFI 변수. 파일 이름은 `<이름>-<GUID>` 다.
const EFIVARS: &str = "/sys/firmware/efi/efivars";
/// `BootOrder` · `Boot####` 가 든 전역 변수의 GUID(UEFI 명세 `EFI_GLOBAL_VARIABLE`).
const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
/// 변수 하나를 읽는 상한. 부팅 항목은 수십 ~ 수백 바이트다(OVMF 66 ~ 211).
const MAX_VAR_BYTES: u64 = 64 * 1024;
/// 부팅 순서에서 보는 항목 수의 상한 — 넘으면 `unknown`.
const MAX_ENTRIES: usize = 64;
/// `EFI_LOAD_OPTION` 의 켜짐 속성 — 꺼진 항목은 부팅 관리자가 건너뛴다.
const LOAD_OPTION_ACTIVE: u32 = 0x1;
/// `EFI_LOAD_OPTION` 의 범주 칸 — 부팅(`0`)이 아닌 항목(앱 `0x100` · 예약값)은 평소 부팅에 쓰지 않는다(UEFI 명세 ·
/// EDK II `BdsEntry` 의 `BootBootOptions` 가 건너뛴다). OVMF 의 UiApp 이 앱 범주다(속성 `0x109` · 실측).
const LOAD_OPTION_CATEGORY: u32 = 0x1F00;
const LOAD_OPTION_CATEGORY_BOOT: u32 = 0x0;
/// 장치 경로 마디의 종류 · 하위 종류.
const MESSAGING: u8 = 0x03;
/// 네트워크로 부팅하는 메시징 마디 — InfiniBand(`09`) · MAC(`0B`) · IPv4(`0C`) · IPv6(`0D`) · iSCSI(`13`) · URI(`18`) ·
/// Wi-Fi(`1C`) · NVMe-oF(`22`). 모두 펌웨어의 네트워크 스택이 부팅 때 돈다.
const NETWORK_SUBTYPES: [u8; 8] = [0x09, 0x0B, 0x0C, 0x0D, 0x13, 0x18, 0x1C, 0x22];
/// UEFI 2.10 이 정한 메시징 마디의 마지막 하위 종류(NVMe-oF) — 그 뒤는 뜻을 모른다.
const MESSAGING_LAST: u8 = 0x22;
/// 명세가 정한 마디 종류 — 하드웨어(`01`) · ACPI(`02`) · 메시징(`03`) · 미디어(`04`) · BBS(`05`) · 끝(`7F`). 그 밖은 뜻을
/// 모른다.
const NODE_TYPES: [u8; 6] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x7F];
/// 옛 BIOS 부팅 장치(BBS) 마디와 그 장치 종류 — 네트워크는 내장 네트워크(`06`) · BEV(`80` — 네트워크 부팅 ROM 의 진입점),
/// 네트워크가 아닌 것은 플로피 · 디스크 · CD · PCMCIA · USB(`01` ~ `05`). 그 밖(`FF` 모름 등)은 가르지 못한다.
const BBS: (u8, u8) = (0x05, 0x01);
const BBS_NETWORK_TYPES: [u16; 2] = [0x0006, 0x0080];
const BBS_LOCAL_TYPES: [u16; 5] = [0x0001, 0x0002, 0x0003, 0x0004, 0x0005];
/// 공급사 고유 마디 — 하드웨어(`01 04`) · 메시징(`03 0A`) · 미디어(`04 03`).
const VENDOR_NODES: [(u8, u8); 3] = [(0x01, 0x04), (0x03, 0x0A), (0x04, 0x03)];
const END: u8 = 0x7F;
const END_ENTIRE: u8 = 0xFF;

const UEFI: &str = "uefi";
const BIOS: &str = "bios";
const YES: &str = "yes";
const NO: &str = "no";
const UNKNOWN: &str = "unknown";

/// 이 기계의 펌웨어 — DMI 가 있으면 한 건(칸을 못 읽으면 0건 + 거부 · 잘림), 없으면 0건.
///
/// **Linux 뿐이다.** 카탈로그가 `windows: false` 로 적어 Windows 범위에서는 빠진다. 스냅샷이 다른 기계의 것일 수 있어
/// 플랫폼을 본다(`kernel` 과 같다).
pub fn firmware<P: FsRead>(fs: &P, scope: &Scope) -> Result<Harvest<FirmwareRecord>, CollectError> {
    let mut h = Harvest::default();
    if scope.platform != Platform::Linux {
        return Ok(h);
    }
    match fs.look(DMI) {
        Seen::Absent => return Ok(h),
        Seen::Locked | Seen::CannotTell => {
            h.deny(DMI);
            return Ok(h);
        }
        Seen::Present => {}
    }
    let mut values = Vec::with_capacity(DMI_FIELDS.len());
    for name in DMI_FIELDS {
        let path = format!("{DMI}/{name}");
        values.push(match fs.look(&path) {
            Seen::Absent => Some(String::new()),
            Seen::Present => read_value(fs, &path, &mut h),
            Seen::Locked | Seen::CannotTell => {
                h.deny(path);
                None
            }
        });
    }
    let Some(values) = values.into_iter().collect::<Option<Vec<String>>>() else {
        return Ok(h);
    };
    let mut v = values.into_iter();
    let mut next = || v.next().unwrap_or_default();
    let boot_mode = boot_mode(fs);
    let network_boot = if boot_mode == UEFI {
        network_boot(fs)
    } else {
        UNKNOWN
    };
    h.records.push(FirmwareRecord {
        vendor: next(),
        version: next(),
        date: next(),
        board_vendor: next(),
        board_name: next(),
        system_vendor: next(),
        product_name: next(),
        boot_mode: boot_mode.to_string(),
        network_boot: network_boot.to_string(),
    });
    Ok(h)
}

/// 이번 부팅의 방식. `/sys/firmware` 가 가려졌거나 물어보지 못했으면 `unknown`.
fn boot_mode<P: FsRead>(fs: &P) -> &'static str {
    match fs.look(EFI) {
        Seen::Present => UEFI,
        Seen::Absent if FIRMWARE_SEEN.iter().any(|p| fs.look(p) == Seen::Present) => BIOS,
        _ => UNKNOWN,
    }
}

/// 부팅 순서(와 다음 한 번의 `BootNext`)가 쓰는 항목에 네트워크 부팅이 있는가.
///
/// **`no` 는 확신할 때만 낸다** — 순서에서 평소 부팅에 쓰는 항목(켜짐 · 부팅 범주)을 하나 이상 읽었고, 읽지 못했거나
/// 가르지 못한 항목이 없을 때다. 순서가 비었거나 쓰는 항목이 하나도 없으면 펌웨어가 플랫폼 기본 부팅으로 넘어가므로
/// (무엇인지 모른다) `unknown` 이다. `BootNext` 는 켜짐 · 범주와 상관없이 그대로 부팅되므로(EDK II `BdsEntry`) 늘 경로를
/// 읽지만, 한 번뿐이라 쓰는 항목의 수에는 세지 않는다.
fn network_boot<P: FsRead>(fs: &P) -> &'static str {
    let Some(order) = read_var(fs, "BootOrder") else {
        return UNKNOWN;
    };
    if order.is_empty() || order.len() % 2 != 0 || order.len() / 2 > MAX_ENTRIES {
        return UNKNOWN;
    }
    let mut unsure = false;
    // (번호, BootNext 인가)
    let mut ids = Vec::with_capacity(order.len() / 2 + 1);
    // 다음 부팅 한 번만 쓰는 항목 — 걸려 있으면 순서보다 먼저 쓴다.
    match fs.look(&var_path("BootNext")) {
        Seen::Absent => {}
        Seen::Present => match read_var(fs, "BootNext") {
            Some(v) if v.len() == 2 => ids.push((u16::from_le_bytes([v[0], v[1]]), true)),
            _ => unsure = true,
        },
        Seen::Locked | Seen::CannotTell => unsure = true,
    }
    ids.extend(
        order
            .chunks_exact(2)
            .map(|c| (u16::from_le_bytes([c[0], c[1]]), false)),
    );
    let mut used = 0usize;
    for (id, next) in ids {
        let name = format!("Boot{id:04X}");
        match fs.look(&var_path(&name)) {
            // 순서에만 남은 번호 — 부팅 항목이 없으니 부팅 관리자도 건너뛴다.
            Seen::Absent => continue,
            Seen::Present => {}
            Seen::Locked | Seen::CannotTell => {
                unsure = true;
                continue;
            }
        }
        match read_var(fs, &name)
            .as_deref()
            .and_then(|d| load_option(d, next))
        {
            Some(opt) if !opt.used => {}
            Some(opt) => {
                if !next {
                    used += 1;
                }
                match opt.path {
                    PathKind::Network => return YES,
                    PathKind::Unclear => unsure = true,
                    PathKind::Other => {}
                }
            }
            None => unsure = true,
        }
    }
    if unsure || used == 0 {
        UNKNOWN
    } else {
        NO
    }
}

fn var_path(name: &str) -> String {
    format!("{EFIVARS}/{name}-{GLOBAL}")
}

/// 변수의 값 — 파일 앞의 변수 속성 4바이트를 뗀다. 없거나 · 읽지 못했거나 · 상한을 넘었거나 · 4바이트보다 짧으면 `None`.
fn read_var<P: FsRead>(fs: &P, name: &str) -> Option<Vec<u8>> {
    match fs.read_file(&var_path(name), MAX_VAR_BYTES) {
        Ok(Some(bytes)) if bytes.len() as u64 <= MAX_VAR_BYTES && bytes.len() >= 4 => {
            Some(bytes[4..].to_vec())
        }
        _ => None,
    }
}

/// 부팅 항목 하나에서 판정에 쓰는 둘.
struct LoadOption {
    /// 이번 부팅에 쓰는가 — `BootNext` 면 늘, 순서의 항목이면 켜졌고 부팅 범주일 때.
    used: bool,
    path: PathKind,
}

/// 장치 경로가 무엇을 가리키는가.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathKind {
    /// 네트워크 마디가 있다 — [`NETWORK_SUBTYPES`] 의 메시징 마디, 또는 네트워크 종류의 BBS 마디.
    Network,
    /// 네트워크 마디는 없는데 뜻을 모르는 마디가 있다 — 공급사 고유 마디(그 뜻은 공급사만 안다 · 네트워크 카드를 공급사
    /// 마디 하나로 적는 펌웨어가 있다), 명세가 정하지 않은 종류 · 메시징 하위 종류, 모르는 BBS 장치 종류. 가르지 못한다.
    Unclear,
    /// 둘 다 없다 — 디스크 · 파일 · 펌웨어 안의 앱 따위.
    Other,
}

/// `EFI_LOAD_OPTION` 을 읽는다 — 모양이 아니면 `None`. `next`(`BootNext` 가 가리킨 항목)가 아니면, 평소 부팅에 쓰지 않는
/// 항목(꺼짐 · 부팅이 아닌 범주)은 부팅 관리자가 건너뛰므로 경로를 읽지 않는다(깨진 그런 항목 하나가 결과를 `unknown`
/// 으로 만들지 않게).
fn load_option(d: &[u8], next: bool) -> Option<LoadOption> {
    let attrs = u32::from_le_bytes(d.get(0..4)?.try_into().ok()?);
    let in_order = attrs & LOAD_OPTION_ACTIVE != 0
        && attrs & LOAD_OPTION_CATEGORY == LOAD_OPTION_CATEGORY_BOOT;
    if !next && !in_order {
        return Some(LoadOption {
            used: false,
            path: PathKind::Other,
        });
    }
    let path_len = usize::from(u16::from_le_bytes(d.get(4..6)?.try_into().ok()?));
    // 설명 — UTF-16 두 바이트씩, `00 00` 으로 끝난다.
    let mut i = 6;
    loop {
        let c = d.get(i..i + 2)?;
        i += 2;
        if c == [0, 0] {
            break;
        }
    }
    let path = d.get(i..i.checked_add(path_len)?)?;
    Some(LoadOption {
        used: true,
        path: path_kind(path)?,
    })
}

/// 장치 경로를 가른다 — 끝 마디까지 길이가 맞지 않으면 `None`.
fn path_kind(mut p: &[u8]) -> Option<PathKind> {
    let (mut network, mut unclear) = (false, false);
    loop {
        let head = p.get(0..4)?;
        let (kind, sub) = (head[0], head[1]);
        let len = usize::from(u16::from_le_bytes([head[2], head[3]]));
        if len < 4 {
            return None;
        }
        let node = p.get(..len)?;
        if kind == END && sub == END_ENTIRE {
            return Some(if network {
                PathKind::Network
            } else if unclear {
                PathKind::Unclear
            } else {
                PathKind::Other
            });
        }
        if kind == MESSAGING && NETWORK_SUBTYPES.contains(&sub) {
            network = true;
        }
        if (kind, sub) == BBS {
            // BBS 마디 — 장치 종류(u16)가 마디의 넷째 바이트부터다. 짧으면 가르지 못한다.
            let t = u16::from_le_bytes(node.get(4..6)?.try_into().ok()?);
            network |= BBS_NETWORK_TYPES.contains(&t);
            unclear |= !BBS_NETWORK_TYPES.contains(&t) && !BBS_LOCAL_TYPES.contains(&t);
        }
        unclear |= VENDOR_NODES.contains(&(kind, sub))
            || !NODE_TYPES.contains(&kind)
            || (kind == MESSAGING && sub > MESSAGING_LAST);
        p = p.get(len..)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use remedy_platform::read::WalkResult;
    use remedy_platform::PlatformError;
    use std::collections::BTreeMap;

    /// 자리 하나가 백엔드에 어떻게 보이는가(`kernel.rs` 시험과 같은 꼴).
    #[derive(Clone)]
    enum At {
        /// 읽힌다 — 폴더면 빈 바이트.
        Bytes(Vec<u8>),
        /// 백엔드가 상한을 넘었다고 답한다(`Ok(None)`).
        TooBig,
        /// 없다.
        Missing,
        /// 있는데 열리지 않는다.
        Locked,
        /// 있는지조차 묻지 못한다.
        CannotTell,
    }

    struct Fake(BTreeMap<String, At>);

    impl Fake {
        fn set(&mut self, path: &str, at: At) {
            self.0.insert(path.to_string(), at);
        }
        fn at(&self, path: &str) -> At {
            self.0.get(path).cloned().unwrap_or(At::Missing)
        }
    }

    fn io(path: &str, kind: std::io::ErrorKind) -> PlatformError {
        PlatformError::Io {
            path: path.to_string(),
            source: std::io::Error::from(kind),
        }
    }

    impl FsRead for Fake {
        fn walk(&self, _root: &str, _limit: usize) -> Result<WalkResult, PlatformError> {
            Ok(WalkResult::default())
        }
        fn read_file(&self, path: &str, _max: u64) -> Result<Option<Vec<u8>>, PlatformError> {
            use std::io::ErrorKind;
            match self.at(path) {
                At::Bytes(b) => Ok(Some(b)),
                At::TooBig => Ok(None),
                At::Missing => Err(io(path, ErrorKind::NotFound)),
                At::Locked => Err(io(path, ErrorKind::PermissionDenied)),
                At::CannotTell => Err(io(path, ErrorKind::Other)),
            }
        }
        fn look(&self, path: &str) -> Seen {
            match self.at(path) {
                At::Bytes(_) | At::TooBig => Seen::Present,
                At::Missing => Seen::Absent,
                At::Locked => Seen::Locked,
                At::CannotTell => Seen::CannotTell,
            }
        }
    }

    fn text(s: &str) -> At {
        At::Bytes(s.as_bytes().to_vec())
    }

    /// `od -An -tx1` 의 출력을 바이트로 — M0 에서 뜬 값을 그대로 옮겨 적는다.
    fn hex(s: &str) -> Vec<u8> {
        s.split_whitespace()
            .map(|b| u8::from_str_radix(b, 16).unwrap())
            .collect()
    }

    fn linux() -> Scope {
        Scope::diagnostic(Vec::new(), Platform::Linux)
    }

    fn dmi(name: &str) -> String {
        format!("{DMI}/{name}")
    }

    /// 리눅스 랩 VM(VMware · 옛 BIOS)에서 읽은 꼴 그대로 — 2026-12-03 M0.
    fn vmware_bios() -> Fake {
        let mut f = Fake(BTreeMap::new());
        f.set(DMI, At::Bytes(Vec::new()));
        for (name, value) in [
            ("bios_vendor", "Phoenix Technologies LTD\n"),
            ("bios_version", "6.00\n"),
            ("bios_date", "11/12/2020\n"),
            ("board_vendor", "Intel Corporation\n"),
            ("board_name", "440BX Desktop Reference Platform\n"),
            ("sys_vendor", "VMware, Inc.\n"),
            ("product_name", "VMware Virtual Platform\n"),
        ] {
            f.set(&dmi(name), text(value));
        }
        f.set("/sys/firmware/acpi", At::Bytes(Vec::new()));
        f.set("/sys/firmware/dmi", At::Bytes(Vec::new()));
        f
    }

    /// QEMU + OVMF(Debian 12 `ovmf` 2022.11-6+deb12u2 · q35)에서 읽은 꼴 — 보드 칸 파일이 없다. 부팅 항목은 M0 의
    /// 바이트 그대로다(UiApp · DVD · PXEv4 · HTTPv4 · Shell).
    fn ovmf() -> Fake {
        let mut f = Fake(BTreeMap::new());
        f.set(DMI, At::Bytes(Vec::new()));
        for (name, value) in [
            ("bios_vendor", "EFI Development Kit II / OVMF\n"),
            ("bios_version", "0.0.0\n"),
            ("bios_date", "02/06/2015\n"),
            ("sys_vendor", "QEMU\n"),
            ("product_name", "Standard PC (Q35 + ICH9, 2009)\n"),
        ] {
            f.set(&dmi(name), text(value));
        }
        f.set(EFI, At::Bytes(Vec::new()));
        f.set(&var_path("BootOrder"), At::Bytes(hex(BOOT_ORDER)));
        f.set(&var_path("Boot0000"), At::Bytes(hex(BOOT_UIAPP)));
        f.set(&var_path("Boot0001"), At::Bytes(hex(BOOT_DVD)));
        f.set(&var_path("Boot0002"), At::Bytes(hex(BOOT_PXE4)));
        f.set(&var_path("Boot0005"), At::Bytes(hex(BOOT_HTTP4)));
        f.set(&var_path("Boot0007"), At::Bytes(hex(BOOT_SHELL)));
        f
    }

    /// `BootOrder` — 0000 ~ 0007(0003 · 0004 · 0006 은 위 `ovmf()` 에 두지 않아 *순서에만 남은 번호* 다).
    const BOOT_ORDER: &str = "07 00 00 00 00 00 01 00 02 00 03 00 04 00 05 00 06 00 07 00";
    const BOOT_UIAPP: &str = "07 00 00 00 09 01 00 00 2c 00 55 00 69 00 41 00
        70 00 70 00 00 00 04 07 14 00 c9 bd b8 7c eb f8 34 4f aa ea 3e e4 af 65 16 a1 04 06 14 00 21 aa
        2c 46 14 76 03 45 83 6e 8a b6 f4 66 23 31 7f ff 04 00";
    const BOOT_DVD: &str = "07 00 00 00 01 00 00 00 20 00 55 00 45 00 46 00
        49 00 20 00 51 00 45 00 4d 00 55 00 20 00 44 00 56 00 44 00 2d 00 52 00 4f 00 4d 00 20 00 51 00
        4d 00 30 00 30 00 30 00 30 00 35 00 20 00 00 00 02 01 0c 00 d0 41 03 0a 00 00 00 00 01 01 06 00
        02 1f 03 12 0a 00 02 00 ff ff 00 00 7f ff 04 00 4e ac 08 81 11 9f 59 4d 85 0e e2 1a 52 2c 59 b2";
    const BOOT_PXE4: &str = "07 00 00 00 01 00 00 00 3b 00 55 00 45 00 46 00
        49 00 20 00 50 00 58 00 45 00 76 00 34 00 20 00 28 00 4d 00 41 00 43 00 3a 00 35 00 32 00 35 00
        34 00 30 00 30 00 31 00 32 00 33 00 34 00 35 00 36 00 29 00 00 00 02 01 0c 00 d0 41 03 0a 00 00
        00 00 01 01 06 00 00 02 03 0b 25 00 52 54 00 12 34 56 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        00 00 00 00 00 00 00 00 00 00 00 00 01 7f ff 04 00 4e ac 08 81 11 9f 59 4d 85 0e e2 1a 52 2c 59
        b2";
    const BOOT_HTTP4: &str = "07 00 00 00 01 00 00 00 5a 00 55 00 45 00 46 00
        49 00 20 00 48 00 54 00 54 00 50 00 76 00 34 00 20 00 28 00 4d 00 41 00 43 00 3a 00 35 00 32 00
        35 00 34 00 30 00 30 00 31 00 32 00 33 00 34 00 35 00 36 00 29 00 00 00 02 01 0c 00 d0 41 03 0a
        00 00 00 00 01 01 06 00 00 02 03 0b 25 00 52 54 00 12 34 56 00 00 00 00 00 00 00 00 00 00 00 00
        00 00 00 00 00 00 00 00 00 00 00 00 00 00 01 03 0c 1b 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        00 00 00 00 00 00 00 00 00 00 03 18 04 00 7f ff 04 00 4e ac 08 81 11 9f 59 4d 85 0e e2 1a 52 2c
        59 b2";
    const BOOT_SHELL: &str = "07 00 00 00 01 00 00 00 2c 00 45 00 46 00 49 00
        20 00 49 00 6e 00 74 00 65 00 72 00 6e 00 61 00 6c 00 20 00 53 00 68 00 65 00 6c 00 6c 00 00 00
        04 07 14 00 c9 bd b8 7c eb f8 34 4f aa ea 3e e4 af 65 16 a1 04 06 14 00 83 a5 04 7c 3e 9e 1c 4f
        ad 65 e0 52 68 d0 b4 d1 7f ff 04 00";

    fn one(f: &Fake) -> FirmwareRecord {
        let h = firmware(f, &linux()).unwrap();
        assert_eq!(h.denied_dirs, 0, "{:?}", h.denied_paths);
        assert!(!h.truncated);
        assert_eq!(h.records.len(), 1);
        h.records[0].clone()
    }

    #[test]
    fn a_bios_machine_is_one_record_without_the_trailing_newlines() {
        assert_eq!(
            one(&vmware_bios()),
            FirmwareRecord {
                vendor: "Phoenix Technologies LTD".into(),
                version: "6.00".into(),
                date: "11/12/2020".into(),
                board_vendor: "Intel Corporation".into(),
                board_name: "440BX Desktop Reference Platform".into(),
                system_vendor: "VMware, Inc.".into(),
                product_name: "VMware Virtual Platform".into(),
                boot_mode: "bios".into(),
                network_boot: "unknown".into(),
            }
        );
    }

    /// OVMF 는 보드 칸을 내지 않는다 — 없는 칸은 `""` 이고 거부가 아니다. 부팅 순서의 PXEv4 · HTTPv4 가 네트워크다.
    #[test]
    fn an_ovmf_guest_boots_uefi_with_network_entries() {
        let r = one(&ovmf());
        assert_eq!(r.vendor, "EFI Development Kit II / OVMF");
        assert_eq!(r.version, "0.0.0");
        assert_eq!((r.board_vendor.as_str(), r.board_name.as_str()), ("", ""));
        assert_eq!(r.boot_mode, "uefi");
        assert_eq!(r.network_boot, "yes");
    }

    /// 네트워크 항목이 순서에 없으면 `no` — 순서에만 남은 번호(파일이 없는 `Boot0003` 등)는 건너뛴다.
    #[test]
    fn no_network_entry_in_the_order_is_no() {
        let mut f = ovmf();
        f.set(
            &var_path("BootOrder"),
            At::Bytes(hex("07 00 00 00 00 00 01 00 03 00 07 00")),
        );
        assert_eq!(one(&f).network_boot, "no");
    }

    /// 꺼진 항목은 부팅 관리자가 건너뛴다 — 네트워크 항목이 꺼져 있고 쓰는 항목(DVD)에 없으면 `no`. 꺼진 항목뿐이면
    /// 펌웨어가 플랫폼 기본 부팅으로 넘어가므로 `unknown`.
    #[test]
    fn an_inactive_network_entry_does_not_count() {
        let mut f = ovmf();
        let mut off = hex(BOOT_PXE4);
        off[4] = 0x00;
        f.set(&var_path("Boot0002"), At::Bytes(off));
        f.set(
            &var_path("BootOrder"),
            At::Bytes(hex("07 00 00 00 02 00 01 00")),
        );
        assert_eq!(one(&f).network_boot, "no");
        f.set(&var_path("BootOrder"), At::Bytes(hex("07 00 00 00 02 00")));
        assert_eq!(one(&f).network_boot, "unknown");
    }

    /// 꺼진 항목은 경로를 읽지 않는다 — 깨진 꺼진 항목 하나가 `no` 를 `unknown` 으로 바꾸지 않는다.
    #[test]
    fn a_broken_inactive_entry_is_skipped() {
        let mut f = ovmf();
        f.set(
            &var_path("BootOrder"),
            At::Bytes(hex("07 00 00 00 03 00 01 00")),
        );
        f.set(
            &var_path("Boot0003"),
            At::Bytes(hex("07 00 00 00 00 00 00 00 ff ff")),
        );
        assert_eq!(one(&f).network_boot, "no");
    }

    /// 빈 순서 · 가리키는 항목이 모두 없는 순서는 `unknown` — 펌웨어가 무엇으로 부팅할지 모른다.
    #[test]
    fn an_empty_or_dangling_order_is_unknown() {
        for order in ["07 00 00 00", "07 00 00 00 03 00 04 00"] {
            let mut f = ovmf();
            f.set(&var_path("BootOrder"), At::Bytes(hex(order)));
            assert_eq!(one(&f).network_boot, "unknown", "{order}");
        }
    }

    /// 장치 경로 마디 하나 — 종류 · 하위 종류 · 길이(머리 4 포함) · 내용.
    fn node(kind: u8, sub: u8, body: &[u8]) -> Vec<u8> {
        let len = u16::try_from(body.len() + 4).unwrap().to_le_bytes();
        [&[kind, sub, len[0], len[1]][..], body].concat()
    }

    /// efivars 파일 꼴의 켜진 부팅 항목 — 변수 속성 4 · 항목 속성 · 경로 길이 · 설명 `X` · 경로 · 끝 마디.
    fn entry(nodes: &[Vec<u8>]) -> At {
        let mut path = nodes.concat();
        path.extend([0x7f, 0xff, 0x04, 0x00]);
        let len = u16::try_from(path.len()).unwrap().to_le_bytes();
        let head = [7, 0, 0, 0, 1, 0, 0, 0, len[0], len[1], b'X', 0, 0, 0];
        At::Bytes([&head[..], &path].concat())
    }

    /// 네트워크 마디 없이 공급사 고유 마디를 담은 켜진 항목은 가르지 못한다 — 네트워크 카드를 공급사 마디 하나로 적는
    /// 펌웨어가 있다. 다른 항목에 네트워크가 있으면 그대로 `yes` 다.
    #[test]
    fn a_vendor_node_entry_is_unsure() {
        let pci = node(0x01, 0x01, &[0, 2]);
        for vendor in [
            node(0x01, 0x04, &[0xab; 16]),
            node(0x03, 0x0a, &[0xcd; 16]),
            node(0x04, 0x03, &[0xef; 16]),
        ] {
            let mut f = ovmf();
            f.set(
                &var_path("BootOrder"),
                At::Bytes(hex("07 00 00 00 01 00 09 00")),
            );
            f.set(&var_path("Boot0009"), entry(&[pci.clone(), vendor]));
            assert_eq!(one(&f).network_boot, "unknown");
            f.set(
                &var_path("BootOrder"),
                At::Bytes(hex("07 00 00 00 09 00 02 00")),
            );
            assert_eq!(one(&f).network_boot, "yes");
        }
    }

    /// 옛 BIOS 부팅 장치(BBS) 마디 — 장치 종류가 내장 네트워크 · BEV 면 네트워크, 디스크면 아니다. 모르는 종류(`FF`)와
    /// 짧은 마디는 *모름*.
    #[test]
    fn a_bbs_node_is_network_by_its_device_type() {
        for (t, want) in [
            (0x0006u16, "yes"),
            (0x0080, "yes"),
            (0x0002, "no"),
            (0x0003, "no"),
            (0x00ff, "unknown"),
        ] {
            let mut f = ovmf();
            f.set(
                &var_path("BootOrder"),
                At::Bytes(hex("07 00 00 00 01 00 09 00")),
            );
            let b = t.to_le_bytes();
            f.set(
                &var_path("Boot0009"),
                entry(&[node(0x05, 0x01, &[b[0], b[1], 0, 0, b'N', 0])]),
            );
            assert_eq!(one(&f).network_boot, want, "{t:#06x}");
        }
        let mut f = ovmf();
        f.set(&var_path("BootOrder"), At::Bytes(hex("07 00 00 00 09 00")));
        f.set(&var_path("Boot0009"), entry(&[node(0x05, 0x01, &[0x80])]));
        assert_eq!(one(&f).network_boot, "unknown");
    }

    /// 다음 한 번만 쓰는 `BootNext` 가 네트워크 항목을 가리키면 순서에 없어도 `yes`. 읽지 못하면 *모름*.
    #[test]
    fn boot_next_counts() {
        let mut f = ovmf();
        f.set(
            &var_path("BootOrder"),
            At::Bytes(hex("07 00 00 00 01 00 07 00")),
        );
        assert_eq!(one(&f).network_boot, "no");
        f.set(&var_path("BootNext"), At::Bytes(hex("07 00 00 00 02 00")));
        assert_eq!(one(&f).network_boot, "yes");
        for at in [At::Locked, At::Bytes(hex("07 00 00 00 02"))] {
            f.set(&var_path("BootNext"), at);
            assert_eq!(one(&f).network_boot, "unknown");
        }
    }

    /// 부팅 칸은 **거부로 세지 않는다** — 읽지 못하면 `unknown` 이고 DMI 칸은 그대로 담는다.
    #[test]
    fn unreadable_boot_variables_are_unknown_not_denied() {
        for at in [
            At::Missing,
            At::Locked,
            At::CannotTell,
            At::TooBig,
            At::Bytes(vec![7, 0]),
        ] {
            let mut f = ovmf();
            f.set(&var_path("BootOrder"), at);
            assert_eq!(one(&f).network_boot, "unknown");
        }
        // 홀수 길이 · 상한을 넘는 수의 순서.
        let too_many = format!("07 00 00 00 {}", "00 00 ".repeat(MAX_ENTRIES + 1));
        for order in ["07 00 00 00 00".to_string(), too_many] {
            let mut f = ovmf();
            f.set(&var_path("BootOrder"), At::Bytes(hex(&order)));
            assert_eq!(one(&f).network_boot, "unknown", "{order:.20}");
        }
        // 항목을 읽지 못했고 다른 항목에 네트워크가 없다.
        for at in [At::Locked, At::CannotTell, At::TooBig] {
            let mut f = ovmf();
            f.set(
                &var_path("BootOrder"),
                At::Bytes(hex("07 00 00 00 00 00 02 00")),
            );
            f.set(&var_path("Boot0002"), at);
            assert_eq!(one(&f).network_boot, "unknown");
        }
    }

    /// 네트워크 항목이 하나라도 확실하면 다른 항목을 못 읽었어도 `yes` 다.
    #[test]
    fn one_certain_network_entry_is_yes_even_with_an_unreadable_one() {
        let mut f = ovmf();
        f.set(&var_path("Boot0001"), At::Locked);
        assert_eq!(one(&f).network_boot, "yes");
    }

    /// 장치 경로의 길이가 어긋나거나 끝 마디가 없거나 설명이 끝나지 않으면 그 항목은 *모름* 이다.
    #[test]
    fn a_broken_load_option_is_unsure() {
        let good = hex(BOOT_DVD);
        let cases: Vec<Vec<u8>> = vec![
            good[..good.len() - 30].to_vec(), // 장치 경로가 잘렸다
            good[..10].to_vec(),              // 설명이 끝나지 않았다
            {
                let mut b = good.clone();
                let end = b
                    .windows(4)
                    .position(|w| w == [0x7f, 0xff, 0x04, 0x00])
                    .unwrap();
                b[end + 1] = 0x01; // 끝 마디가 *인스턴스 끝* 으로 — 경로가 끝나지 않는다
                b
            },
            {
                let mut b = good.clone();
                let pci = b
                    .windows(4)
                    .position(|w| w == [0x01, 0x01, 0x06, 0x00])
                    .unwrap();
                b[pci + 2] = 0x02; // 마디 길이 4 미만
                b
            },
        ];
        // 순서에 멀쩡한 Shell(0007)을 함께 둔다 — 깨진 항목을 *건너뜀* 으로 다루면 `no` 가 되어 이 시험이 잡는다.
        for bytes in cases {
            let mut f = ovmf();
            f.set(
                &var_path("BootOrder"),
                At::Bytes(hex("07 00 00 00 01 00 07 00")),
            );
            f.set(&var_path("Boot0001"), At::Bytes(bytes));
            assert_eq!(one(&f).network_boot, "unknown");
        }
    }

    /// 실측 바이트를 직접 읽는다 — 순서에서 쓰는가 · 네트워크 여부. UiApp 은 앱 범주(속성 `0x109`)라 순서에서 쓰지 않고,
    /// `BootNext` 로 가리키면 경로를 읽는다.
    #[test]
    fn the_measured_load_options_parse() {
        for (bytes, in_order, path) in [
            (BOOT_UIAPP, false, PathKind::Other),
            (BOOT_DVD, true, PathKind::Other),
            (BOOT_PXE4, true, PathKind::Network),
            (BOOT_HTTP4, true, PathKind::Network),
            (BOOT_SHELL, true, PathKind::Other),
        ] {
            let d = hex(bytes);
            let opt = load_option(&d[4..], false).unwrap();
            assert_eq!(opt.used, in_order, "{bytes:.40}");
            let opt = load_option(&d[4..], true).unwrap();
            assert_eq!((opt.used, opt.path), (true, path), "{bytes:.40}");
        }
    }

    /// 부팅이 아닌 범주(앱)의 항목은 순서에 있어도 쓰지 않는다 — UiApp 과 꺼진 PXE 뿐인 순서는 쓰는 항목이 없어
    /// `unknown`(검토 입력 그대로). 앱 범주의 네트워크 항목도 세지 않는다.
    #[test]
    fn an_app_category_entry_does_not_count() {
        let mut f = ovmf();
        let mut off = hex(BOOT_PXE4);
        off[4] = 0x00;
        f.set(&var_path("Boot0002"), At::Bytes(off));
        f.set(
            &var_path("BootOrder"),
            At::Bytes(hex("07 00 00 00 00 00 02 00")),
        );
        assert_eq!(one(&f).network_boot, "unknown");
        let mut app = hex(BOOT_PXE4);
        app[5] = 0x01; // 속성 0x101 — 켜짐 · 앱 범주
        f.set(&var_path("Boot0002"), At::Bytes(app));
        f.set(
            &var_path("BootOrder"),
            At::Bytes(hex("07 00 00 00 02 00 01 00")),
        );
        assert_eq!(one(&f).network_boot, "no");
    }

    /// `BootNext` 는 꺼진 항목이어도 그대로 부팅된다 — 꺼진 PXE 를 가리키면 `yes`. 한 번뿐이라 쓰는 항목으로 세지 않는다
    /// — 순서에 쓰는 항목이 없으면 `BootNext` 가 디스크여도 `unknown`.
    #[test]
    fn boot_next_ignores_the_active_bit_but_is_not_counted() {
        let mut f = ovmf();
        let mut off = hex(BOOT_PXE4);
        off[4] = 0x00;
        f.set(&var_path("Boot0002"), At::Bytes(off));
        f.set(&var_path("BootOrder"), At::Bytes(hex("07 00 00 00 01 00")));
        f.set(&var_path("BootNext"), At::Bytes(hex("07 00 00 00 02 00")));
        assert_eq!(one(&f).network_boot, "yes");
        f.set(&var_path("BootOrder"), At::Bytes(hex("07 00 00 00 00 00")));
        f.set(&var_path("BootNext"), At::Bytes(hex("07 00 00 00 01 00")));
        assert_eq!(one(&f).network_boot, "unknown");
    }

    /// 네트워크로 부팅하는 메시징 마디는 MAC 마디 없이도 `yes` 다. 뜻을 모르는 마디(정하지 않은 종류 · NVMe-oF 뒤의 메시징
    /// 하위 종류)는 *모름*.
    #[test]
    fn network_subtypes_and_unknown_nodes() {
        let pci = node(0x01, 0x01, &[0, 2]);
        for (n, want) in [
            (node(0x03, 0x13, &[0; 14]), "yes"),    // iSCSI
            (node(0x03, 0x09, &[0; 34]), "yes"),    // InfiniBand
            (node(0x03, 0x1c, &[0; 32]), "yes"),    // Wi-Fi
            (node(0x03, 0x22, &[0; 20]), "yes"),    // NVMe-oF
            (node(0x03, 0x12, &[0; 6]), "no"),      // SATA
            (node(0x03, 0x17, &[0; 12]), "no"),     // NVMe
            (node(0x03, 0x23, &[0; 4]), "unknown"), // 정하지 않은 메시징 하위 종류
            (node(0x06, 0x01, &[0; 4]), "unknown"), // 정하지 않은 종류
        ] {
            let mut f = ovmf();
            f.set(&var_path("BootOrder"), At::Bytes(hex("07 00 00 00 09 00")));
            f.set(&var_path("Boot0009"), entry(&[pci.clone(), n.clone()]));
            assert_eq!(one(&f).network_boot, want, "{n:02x?}");
        }
    }

    /// **DMI 폴더가 없으면 0건이고 거부가 아니다**(WSL2 · 그 위 컨테이너 실측). 물어보지 못했으면 거부다.
    #[test]
    fn no_dmi_is_no_record_and_no_denial() {
        let h = firmware(&Fake(BTreeMap::new()), &linux()).unwrap();
        assert!(h.records.is_empty());
        assert_eq!(h.denied_dirs, 0);
        assert!(!h.truncated);
        for at in [At::Locked, At::CannotTell] {
            let mut f = vmware_bios();
            f.set(DMI, at);
            let h = firmware(&f, &linux()).unwrap();
            assert!(h.records.is_empty());
            assert_eq!(h.denied_paths, vec![DMI.to_string()]);
        }
    }

    /// 칸 파일이 있는데 열리지 않으면 거부 · 상한을 넘으면 잘림이고 **레코드를 담지 않는다** — 빈 칸은 *"펌웨어가 내지
    /// 않았다"* 로 읽힌다. 없는 칸은 `""` 이다.
    #[test]
    fn an_unreadable_dmi_field_drops_the_record() {
        for name in DMI_FIELDS {
            for at in [At::Locked, At::CannotTell] {
                let mut f = vmware_bios();
                f.set(&dmi(name), at);
                let h = firmware(&f, &linux()).unwrap();
                assert!(h.records.is_empty(), "{name}");
                assert_eq!(h.denied_paths, vec![dmi(name)]);
            }
            let mut f = vmware_bios();
            f.set(&dmi(name), At::TooBig);
            let h = firmware(&f, &linux()).unwrap();
            assert!(h.records.is_empty(), "{name}");
            assert!(h.truncated);
            assert_eq!(h.denied_dirs, 0);
            let mut f = vmware_bios();
            f.set(&dmi(name), At::Missing);
            assert_eq!(firmware(&f, &linux()).unwrap().records.len(), 1, "{name}");
        }
    }

    /// `/sys/firmware` 가 가려진 컨테이너(빈 tmpfs · 실측) — DMI 칸은 담고 부팅 두 칸은 `unknown`.
    #[test]
    fn a_masked_sys_firmware_is_unknown_boot() {
        let mut f = vmware_bios();
        f.set("/sys/firmware/acpi", At::Missing);
        f.set("/sys/firmware/dmi", At::Missing);
        let r = one(&f);
        assert_eq!(
            (r.boot_mode.as_str(), r.network_boot.as_str()),
            ("unknown", "unknown")
        );
        assert_eq!(r.version, "6.00");
        let mut f = vmware_bios();
        f.set(EFI, At::CannotTell);
        assert_eq!(one(&f).boot_mode, "unknown");
    }

    /// **Linux 뿐이다.**
    #[test]
    fn other_platforms_get_nothing() {
        for p in [Platform::Windows, Platform::Darwin] {
            let h = firmware(&ovmf(), &Scope::diagnostic(Vec::new(), p)).unwrap();
            assert!(h.records.is_empty());
            assert_eq!(h.denied_dirs, 0);
        }
    }
}
