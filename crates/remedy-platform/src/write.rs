//! 쓰기 경계 — **P2 에서는 비어 있다. 그것이 게이트다.**
//!
//! 설계-09 P2 의 게이트는 "여기까지 읽기만 한다" 이다. 파괴 동작의 시그니처를
//! 지금 정해 두면 그것을 부르는 코드가 생기고, 게이트는 문서에만 남는다.
//!
//! **복원 쓰기가 P5 로 먼저 들어오고**, Op 별 파괴 쓰기가 P6(격리) →
//! P7(되돌릴 수 있는 것) → P8(되돌릴 수 없는 것) 순서로 뒤따른다. 그 순서 자체가
//! 안전 장치다 — 격리와 복원이 첫 파괴보다 먼저다 (설계-09 §2).
//!
//! 격리 컨테이너와 저널은 **이 경계를 지나지 않는다.** 그것은 remedy 가 자기 상태
//! 디렉터리에 쓰는 것이라 시스템 변경이 아니고, 여기 섞으면 "시스템에 손대는 곳은
//! 여기 하나" 라는 성질이 흐려진다 (설계-03 §5).
//!
//! # 이 모듈이 지켜야 할 성질
//!
//! - 대상은 **완전히 구체화된 형태**로만 받는다. 경로를 재해석하거나 새 대상을
//!   탐색하지 않는다 (불변식 P, 설계-03 §1).
//! - `read` 의 trait 을 여기서 재수출하지 않는다. 한 곳에서 읽고 쓸 수 있게 되면
//!   `remedy-apply` 가 탐색을 시작할 수 있다.

use crate::PlatformError;
use serde::{Deserialize, Serialize};

/// 복원할 때 되살려야 할 메타데이터.
///
/// 컨테이너에 담긴 것을 그대로 옮겨 온 값이며, **여기서 새로 계산하지 않는다.**
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeta {
    /// 수정 시각. **에포크 초와 나노초로 담는다.**
    ///
    /// 사람이 읽는 문자열로 담으면 되돌릴 때 다시 파싱해야 하고, 그 왕복에서
    /// 정밀도가 깎인다. 설계-02 §9 는 mtime 을 "나노초 정밀도 값" 으로 저장하라고
    /// 적었다.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime_nanos: Option<u32>,
    /// 생성 시각. **Windows 에서만 되돌릴 수 있다.**
    ///
    /// Unix 에는 btime 설정 syscall 이 없다. Windows 에는 `SetFileTime` 이 있고
    /// std 가 `FileTimesExt::set_created` 로 그것을 안전하게 연다.
    ///
    /// 이 필드가 뒤늦게 생긴 이유: 담지 않으면 되돌릴 수도 없는데, 담는 자리와
    /// 되돌리는 자리 양쪽이 *"설정 syscall 이 없다"* 는 Unix 의 사실을
    /// **Windows 에서도 되풀이하고 있었다** (2026-08-28 v1 점검, G2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub btime_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub btime_nanos: Option<u32>,
    /// 읽기 전용 여부 (Windows) / 쓰기 비트 (Unix).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readonly: Option<bool>,
    /// Windows 보안 디스크립터. 자기상대 SDDL 문자열.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sddl: Option<String>,
    /// Linux 권한 비트.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// POSIX 소유자(uid · gid). `mode` 와 같은 `metadata` 에서 담는다(이슈 #172 ①).
    ///
    /// **mode 보다 먼저 되돌린다.** chown 이 setuid · setgid 비트와 `security.capability` 를 지우므로, mode 를
    /// 먼저 쓰면 소유자를 바꾸는 순간 그 비트가 사라진다. 1.26.0 까지는 담지도 되돌리지도 않아 root 가 되돌린
    /// 사용자의 파일이 root 소유로 돌아왔다 — 4755 이면 root 의 setuid 다. 칸이 없는 격리물(그 전의 것)은 소유자를
    /// 모르므로 setuid · setgid 를 빼고 되돌린다. 비면 쓰지 않아 Windows 의 `meta` 는 전과 같은 바이트다.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    /// 확장 속성. 값은 임의 바이트라 base64 로 담는다.
    ///
    /// `security.selinux` 가 여기로 실려 온다. 정책이 거부하면 root 라도 되돌리지
    /// 못하므로(설계-02 §9) 그때는 보고서에 적힌다.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub xattrs: std::collections::BTreeMap<String, String>,
}

/// setuid · setgid 비트(`S_ISUID | S_ISGID`). 소유자가 돌아오지 않으면 되돌리는 mode 에서 뺀다.
pub const SETID_BITS: u32 = 0o6000;

/// 꺼낸 사본에는 붙이지 않는 확장 속성([`FileMeta::for_extract`]) — 파일 권능(`security.capability`)과 POSIX ACL
/// (`system.posix_acl_access` · `system.posix_acl_default`)이다. 권능은 setuid 와 같은 부류이고, ACL 의 이름 붙은
/// 항목은 소유자와 같이 숫자 uid · gid 라 다른 기계에서는 같은 번호의 다른 사람이 사본을 읽고 고친다.
const NOT_ON_AN_EXTRACTED_COPY: [&str; 3] = [
    "security.capability",
    ACCESS_ACL,
    "system.posix_acl_default",
];

/// 접근 ACL 을 담는 확장 속성.
const ACCESS_ACL: &str = "system.posix_acl_access";

/// mode 의 group 칸(`S_IRWXG`).
const GROUP_BITS: u32 = 0o070;

/// 접근 ACL 값(담아 둔 base64)에서 **소유 그룹 항목(`ACL_GROUP_OBJ` · `group::`)의 권한**(rwx 3비트)을 읽는다(이슈
/// #172) — 풀지 못하면 `None`. 값은 리눅스 커널의 `posix_acl_xattr` 꼴이다 — little endian u32 version(2) 뒤로 8바이트
/// 항목 {u16 tag · u16 perm · u32 id} 가 이어진다. `group::` 항목은 꼭 하나다.
fn acl_group_obj(b64: &str) -> Option<u32> {
    const VERSION: u32 = 2;
    const HEAD: usize = 4;
    const ENTRY: usize = 8;
    const GROUP_OBJ: u16 = 0x04;
    const PERM_BITS: u16 = 0o7;
    let value = crate::meta::base64_decode(b64)?;
    let (head, entries) = value.split_at_checked(HEAD)?;
    if u32::from_le_bytes(head.try_into().ok()?) != VERSION || !entries.len().is_multiple_of(ENTRY)
    {
        return None;
    }
    let mut found = entries
        .chunks_exact(ENTRY)
        .filter(|e| u16::from_le_bytes([e[0], e[1]]) == GROUP_OBJ);
    let perm = found.next().map(|e| u16::from_le_bytes([e[2], e[3]]))?;
    (found.next().is_none() && perm & !PERM_BITS == 0).then_some(u32::from(perm))
}

impl FileMeta {
    /// 담아 둔 소유자(uid, gid) — 둘 다 있을 때만.
    pub fn owner(&self) -> Option<(u32, u32)> {
        Some((self.uid?, self.gid?))
    }

    /// 꺼내기(`--extract-to`)에 쓸 메타데이터 — **setuid · setgid 와 파일 권능(`security.capability`) · POSIX ACL 을
    /// 빼고 소유자를 비운다**(이슈 #172).
    ///
    /// 꺼낸 것은 원래 자리가 아닌 곳의 사본이다. 거기서 setuid · setgid 나 파일 권능이 살아 있으면 꺼낸 폴더에 남의
    /// 권한으로 도는 실행 파일이 생긴다 — 권능(`cap_setuid` 등)은 setuid 와 같은 부류다. 소유자는 꺼낸 계정이다:
    /// 담아 둔 것은 숫자 uid · gid 라 다른 기계에서 꺼내면 같은 번호의 다른 계정이 사본의 소유자가 되고, 같은
    /// 기계에서도 원래 사용자가 분석용 사본을 고칠 수 있다. ACL 의 이름 붙은 항목(`user:1001:rw-`)도 같은 숫자라
    /// 같은 까닭으로 붙이지 않는다([`NOT_ON_AN_EXTRACTED_COPY`]). 접근 ACL 을 빼면 mode 의 group 칸은 소유 그룹의 실효
    /// 권한(acl(5) — 그 ACL 의 소유 그룹 항목 `group::` 과 mask 가 함께 허락하는 권한)으로 둔다. 확장 ACL 이 있는 파일의
    /// `st_mode` group 칸은 ACL mask 라, 그 칸을 그대로 두면 mask 가 `group::` 보다 넓은 파일에서, `group::` 만으로 두면
    /// ACL 을 단 뒤 `chmod` 로 mask 만 좁힌 파일에서 사본의 소유 그룹(꺼낸 계정의 그룹 · setgid 폴더의 그룹)이 원래보다
    /// 넓은 권한을 얻는다 — 그래서 둘이 함께 허락하는 비트만 남긴다. 그 값을 풀지 못하면 group 칸을 비운다(넓히지 않는
    /// 쪽). 다른 확장 속성은 그대로 둔다. 소유자 칸이 비었다고 계획 · 복원 뒤 보고에 서는 '담지 않았다' 줄은 꺼내기에서
    /// 사실이 아니므로 `remedy-core` 의 꺼내기가 뺀다.
    pub fn for_extract(&self) -> FileMeta {
        let mut xattrs = self.xattrs.clone();
        xattrs.retain(|name, _| !NOT_ON_AN_EXTRACTED_COPY.contains(&name.as_str()));
        let group = self
            .xattrs
            .get(ACCESS_ACL)
            .map(|v| acl_group_obj(v).unwrap_or(0));
        FileMeta {
            mode: self.mode.map(|m| {
                let m = m & !SETID_BITS;
                group.map_or(m, |g| (m & !GROUP_BITS) | ((g << 3) & m & GROUP_BITS))
            }),
            uid: None,
            gid: None,
            xattrs,
            ..self.clone()
        }
    }
}

/// 복원이 실제로 무엇을 되살렸고 무엇을 못 살렸는가.
///
/// **"복원했습니다" 라고 뭉뚱그리지 않는다** (설계-02 §9). `ctime`·`btime` 처럼
/// 설정 syscall 이 아예 없는 항목이 있고, SDDL 은 권한이 있어야 쓴다. 무엇이
/// 빠졌는지 말하지 않으면 사용자는 복원이 완전했다고 믿는다.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreReport {
    pub restored: Vec<String>,
    /// 되살리지 못한 항목과 그 이유.
    pub lost: Vec<LostItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LostItem {
    pub item: String,
    pub reason: String,
}

impl RestoreReport {
    pub fn lose(&mut self, item: impl Into<String>, reason: impl Into<String>) {
        self.lost.push(LostItem {
            item: item.into(),
            reason: reason.into(),
        });
    }
}

/// 되돌릴 자리로 가는 길에서 걸린 링크(이슈 #172 ①) — [`PlatformWrite::link_on_the_way`] 의 답.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkHit {
    /// 되돌릴 자리 자체가 링크다([`LastLink::Refused`] 인 자리).
    Itself { link: String, to: String },
    /// 가는 길의 링크를 root 가 아닌 사용자가 가졌다.
    NotRoot { link: String, uid: u32, to: String },
    /// 가는 길의 링크는 root 의 것이지만, 그 링크가 놓인 폴더를 root 가 아닌 사용자도 바꿀 수 있다 — 사용자가 다른
    /// 자리의 root 링크를 그 폴더로 옮겨 놓았을 수 있다.
    LooseFolder { link: String, to: String },
    /// 없는 폴더 `missing` 아래에서 `..` 로 되짚는다 — 복원이 그 폴더를 새로 만든 뒤 걷지 않은 길로 올라간다.
    ClimbsPastMissing { missing: String },
    /// 링크가 너무 많이 이어진다(커널의 `ELOOP` 와 같은 상한).
    TooMany { link: String },
}

/// 되돌릴 자리 **자체**가 링크일 때 어떻게 보는가 — 가운데 성분은 늘 같게 본다(root 의 링크는 따라가고, 사용자의
/// 링크는 걸린다).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastLink {
    /// 누구의 링크든 걸린다 — 복원이 그 자리를 통째로 다시 쓴다(본문 · 소유자 · mode). 링크를 따라 쓰면 본문과
    /// `chmod` 는 대상에, `lchown` 은 링크에 가서 둘이 갈린다 — 사용자의 본문이 root 소유 setuid 가 될 수 있다.
    Refused,
    /// 가운데 성분처럼 본다. 파일 안의 줄만 고치는 자리(cron · 텍스트 줄 — 치료도 그 링크를 따라 고쳤다), 복원이
    /// 그 안에 링크를 다는 폴더, 그리고 유닛 파일이다 — `systemctl link` 로 단 유닛은 그 자리가 root 의 링크다. 유닛
    /// 쓰기는 `chmod` 를 하지 않고, 믿는 root 링크만 따라가 그 끝을 한 번 열어 본문과 소유자를 그 파일에 쓴다
    /// (`open_through_root_links`).
    Followed,
}

/// 꺼낼 폴더를 **지금 계정만 바꿀 수 있는 자리**로 볼 수 없는 까닭(이슈 #172) — 이미 있는 그 폴더, 또는 그 위
/// 폴더다. [`PlatformWrite::extract_dir_problem`] 의 답.
///
/// 남이 그 폴더를 바꿀 수 있으면 남이 미리 둔 이름에 꺼낸다 — 링크면 그 너머에 root 소유 파일이 생기고, 남의 일반
/// 파일이면 root 가 그 파일을 비우고 담아 둔 본문을 쓰므로 사본이 그 사람의 것으로 남는다. 위 폴더를 남이 바꿀 수
/// 있으면 그 사람이 꺼내는 도중에 같은 부모 안의 이름 바꾸기로 꺼낼 폴더를 링크와 바꿔친다 — 나머지 항목이 그 너머에
/// 쓰인다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtractDirHit {
    /// 폴더가 아니다(링크 · 파일 등 — 링크는 따라가지 않고 본다).
    NotAFolder,
    /// 지금 계정(실효 uid `me`)이 아닌 `uid` 의 폴더다.
    NotMine { uid: u32, me: u32 },
    /// group · other 가 쓸 수 있다(`mode` 는 권한 비트) — sticky 라도 그 안에 새 이름은 누구나 만든다.
    OthersCanWrite { mode: u32 },
    /// 위 폴더 `folder`(링크를 푼 실제 경로)가 root 도 지금 계정도 아닌 `uid` 의 것이다.
    AboveSomeoneElses { folder: String, uid: u32 },
    /// 위 폴더 `folder`(링크를 푼 실제 경로)를 group · other 가 쓸 수 있고 sticky 가 아니다(`mode` 는 권한 비트).
    AboveOthersCanWrite { folder: String, mode: u32 },
}

/// 레지스트리 값 하나의 **원본 그대로** (설계-09 P7).
///
/// 타입 번호와 바이트를 날것으로 든다. 우리 `RegValue` 열거형으로 옮기면
/// 거기에 없는 타입이 `Other` 로 떨어지고 복원이 원본과 달라진다 —
/// **백업은 해석이 아니라 보존이다.**
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryValueBackup {
    /// Windows 레지스트리 타입 번호 (`REG_SZ`=1, `REG_EXPAND_SZ`=2,
    /// `REG_BINARY`=3, `REG_DWORD`=4, `REG_MULTI_SZ`=7 …).
    pub vtype: u32,
    /// 값의 바이트. 문자열이면 UTF-16LE 이고 종단 NUL 을 포함한다.
    pub bytes: Vec<u8>,
}

/// `REG_MULTI_SZ` 의 바이트를 항목 목록으로 되짚는다.
///
/// **이 파싱이 저장소에 한 벌뿐이어야 한다.** 두 벌이던 동안 둘이 갈라져 있었고,
/// 각자 다른 것을 잃었다 (2026-09-05):
///
/// | | 수집기 (`windows.rs::from_reg`) | 백업 (`as_multi`) |
/// |---|---|---|
/// | 빈 항목 | **버렸다** (`filter(!is_empty)`) | 지켰다 |
/// | 종단 없는 손상된 값 | 지켰다 | **통째로 잃었다** |
///
/// 수집기 쪽은 `split('\0')` 이 만들어 내는 종단 조각을 걸러 내려던 것이었는데
/// 진짜 빈 항목까지 함께 가져갔다. 그 결과 실기기의 `BootExecute` 는 5항목인데
/// 스냅샷에 3항목으로 적혔고, `PendingFileRenameOperations` 는 **출발지만 남고
/// 목적지가 사라졌다** — 거기서 빈 목적지는 "지워라" 를 뜻한다.
///
/// # 구조
///
/// 몸통은 `항목\0` 이 이어진 것이고 그 뒤에 목록의 끝을 뜻하는 `\0` 이 하나 더
/// 붙는다. 끝 표시를 떼고, 남은 것을 `\0` 로 가르면 마지막 조각은 마지막 항목의
/// 종단이 만든 빈 것이라 버린다.
///
/// **종단이 없으면 떼지도 버리지도 않는다.** 레지스트리는 임의 바이트를 담을 수
/// 있고, 검체가 종단 없는 값을 써 두면 그것을 못 보는 쪽이 진다 — 잃는 것이
/// 빈 항목 하나가 아니라 **항목 전체**다.
pub fn split_multi_sz(u16s: &[u16]) -> Vec<String> {
    let body = match u16s.split_last() {
        Some((0, rest)) => rest,
        _ => u16s,
    };
    if body.is_empty() {
        return Vec::new();
    }
    let terminated = body.last() == Some(&0);
    let mut out: Vec<String> = body
        .split(|c| *c == 0)
        .map(String::from_utf16_lossy)
        .collect();
    if terminated {
        out.pop();
    }
    out
}

impl RegistryValueBackup {
    /// 문자열 값이면 그 문자열. 아니면 `None`.
    ///
    /// **부분 편집이 이것을 쓴다.** `REG_SZ`·`REG_EXPAND_SZ` 가 아닌 값에서
    /// 문자열을 잘라 내려 하면 그것은 편집이 아니라 손상이다.
    pub fn as_string(&self) -> Option<String> {
        if self.vtype != 1 && self.vtype != 2 {
            return None;
        }
        let u16s: Vec<u16> = self
            .bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|c| *c != 0)
            .collect();
        String::from_utf16(&u16s).ok()
    }

    /// `REG_MULTI_SZ` 의 문자열 목록. 아니면 `None`.
    ///
    /// 재부팅 삭제 큐가 이 타입이다. **읽어서 덧붙여야** 하며, 통째로 덮어쓰면
    /// 다른 설치 관리자가 예약해 둔 항목이 사라진다.
    pub fn as_multi(&self) -> Option<Vec<String>> {
        if self.vtype != 7 {
            return None;
        }
        let u16s: Vec<u16> = self
            .bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(split_multi_sz(&u16s))
    }

    /// 문자열 목록에서 `REG_MULTI_SZ` 를 만든다.
    pub fn from_multi(items: &[String]) -> Self {
        let mut bytes = Vec::new();
        for s in items {
            for u in s.encode_utf16() {
                bytes.extend_from_slice(&u.to_le_bytes());
            }
            bytes.extend_from_slice(&[0, 0]);
        }
        // 목록의 끝은 빈 문자열 하나 더다.
        bytes.extend_from_slice(&[0, 0]);
        Self { vtype: 7, bytes }
    }

    /// `REG_DWORD` 값을 만든다.
    ///
    /// **문자열로 우회할 수 없다.** `from_string(4, "0")` 은 UTF-16 바이트
    /// `30 00 00 00` 을 내고, 그 넷을 수로 읽으면 0 이 아니라 **48** 이다.
    /// 길이가 우연히 4바이트라 레지스트리가 받아들이므로 오류도 나지 않는다.
    pub fn from_dword(n: u32) -> Self {
        Self {
            vtype: 4,
            bytes: n.to_le_bytes().to_vec(),
        }
    }

    /// 문자열에서 같은 타입의 값을 만든다. 종단 NUL 을 붙인다.
    pub fn from_string(vtype: u32, s: &str) -> Self {
        let mut bytes = Vec::with_capacity(s.len() * 2 + 2);
        for u in s.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        bytes.extend_from_slice(&[0, 0]);
        Self { vtype, bytes }
    }
}

/// 쓰기 백엔드.
///
/// P5 에서는 복원 하나뿐이었다. P6 이 파일 파괴를, **P7 이 레지스트리 값**을
/// 더한다.
///
/// # 레지스트리 메서드에 기본 구현을 두는 이유
///
/// 파일만 다루는 백엔드(`FsRestore`, 시험용 가짜)가 레지스트리를 쓸 일이 없다.
/// 기본값은 **`Unsupported` 를 돌려준다** — 조용히 성공하면 백업 없이 파괴한
/// 것과 구분되지 않는다.
/// 재부팅 후 검증 예약의 **고정된 이름** (설계-03 §8 자기 흔적 규칙 1).
///
/// > 도구가 스스로 만든 지속성 항목은 고정된 식별 가능한 이름을 쓰고, 검증
/// > 직후 스스로 제거하며, 감사 로그에 자기 항목으로 기록된다.
///
/// **run_id 를 이름에 넣지 않는다.** 이름이 매번 달라지면 "우리 것" 을 알아볼
/// 수 없고, 지우다 실패한 옛 항목이 쌓여도 아무도 모른다. run_id 는 값 데이터의
/// 명령줄 인자로 들어간다.
pub const SCHEDULED_VERIFY_NAME: &str = "remedy-verify";

/// 예약이 **어디에** 앉고 **누가** 지우는가 — 보고에 그대로 쓴다 (자기 흔적 규칙 3).
///
/// **위치를 호출자가 박아 두면 플랫폼마다 틀린다.** 한동안 `remedy-core` 의
/// `restart.rs` 가 RunOnce 경로를 박아 두었고, 리눅스에서 예약이 되기 시작하면
/// 성공 메시지가 레지스트리 경로를 출력할 뻔했다 (P12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifySite {
    /// 사람이 읽는 자리. Windows 는 RunOnce 값, 리눅스는 유닛 파일 경로.
    pub location: String,
    /// 실행 직전에 그 항목을 지우는 주체 (자기 흔적 규칙 2).
    pub removed_by: RemovedBy,
}

/// 예약 항목을 **실행 직전에** 지우는 주체.
///
/// 규칙 (2) 를 누가 지키는지가 플랫폼마다 다르다 — 그 사실을 사용자에게 그대로
/// 말하려고 둔다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovedBy {
    /// OS 가 지운다 — Windows RunOnce.
    Os,
    /// 항목이 스스로 지운다 — 리눅스 유닛의 `ExecStartPre`.
    Itself,
}

/// 재부팅 뒤 돌 명령줄. **여기 한 곳에서만 만든다.**
///
/// # 왜 함수인가
///
/// 이 문자열은 OS 가 나중에 실행한다. 즉 **우리가 만들어 내보내는 문자열인데
/// 아무도 파싱해 보지 않는 부류**다. 실제로 그래서 `--plugin` 이 빠진 채
/// P10 이 닫혔고, 재부팅 뒤 검증이 사용법 오류로 조용히 끝났다 (2026-08-28
/// v1 점검).
///
/// 순수 함수로 빼 두면 **CLI 가 그 문자열을 그대로 실행해 볼 수 있다** —
/// `remedy-cli/tests/scheduled_verify.rs` 가 그것을 한다.
///
/// 경로에 공백이 있을 수 있어 따옴표로 감싼다. 감싸지 않으면 RunOnce 가 첫
/// 공백에서 잘라 읽는다.
///
/// # 언어를 싣는 이유
///
/// **재부팅 회차는 환경을 물려받지 못한다.** 언어는 `--lang > REMEDY_LANG >
/// 로케일 > en` 으로 정해지는데, RunOnce 는 그 환경변수 없이 돈다. 그래서
/// 국내 배포가 `REMEDY_LANG=ko` 로 치료한 기계가 재부팅 뒤에는 영어로 돌았고,
/// **한 회차의 로그가 앞은 한국어 뒤는 영어**가 됐다 (실측 2026-09-07 P10-F).
///
/// 지금 회차가 정한 언어를 명령에 박아 넣는다 — 한 회차는 한 언어로 읽혀야
/// 한다. `--lang` 은 전역 플래그라 하위 명령보다 뒤에 와도 받아들여진다.
pub fn scheduled_verify_command(
    exe: &std::path::Path,
    run_id: &str,
    plugin: &std::path::Path,
    state_dir: Option<&std::path::Path>,
    lang: remedy_sdk::i18n::Lang,
) -> String {
    let mut cmd = format!(
        "\"{}\" verify --run {run_id} --plugin \"{}\" --lang {}",
        exe.display(),
        plugin.display(),
        lang.id()
    );
    if let Some(d) = state_dir {
        // 기본 자리가 아니면 승인된 계획을 그 아래에서 찾아야 한다.
        cmd.push_str(&format!(" --state-dir \"{}\"", d.display()));
    }
    cmd
}

/// 그 예약이 앉는 자리 (Windows).
///
/// **HKLM 이다.** 치료는 관리자 권한으로 돌고, 재검증도 같은 권한이 필요하다 —
/// `System32\Tasks` 를 다시 읽어야 하기 때문이다. HKCU 에 두면 그 사용자
/// 세션에서만 돌고 권한이 모자란다.
pub const RUNONCE_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";

pub trait PlatformWrite {
    /// 이 백엔드가 무엇인지 사람이 읽을 이름. 감사 로그에 남는다.
    fn backend_name(&self) -> &'static str;

    /// 무엇을 되살릴 수 있고 무엇을 못 살리는지 **미리** 계산한다.
    ///
    /// 설계-02 §9 는 "되살릴 수 없는 항목이 있으면 복원 **실행 전에** 목록으로
    /// 고지한다" 고 요구한다. 실행한 뒤에 알려 주면 이미 늦다.
    fn plan_restore(&self, dest: &str, meta: &FileMeta) -> RestoreReport;

    /// 파일을 원래 자리에 되돌린다.
    ///
    /// `dest` 는 **컨테이너에 적힌 절대 경로 그대로**여야 한다. 이 함수는 경로를
    /// 재해석하지 않고 환경 변수를 전개하지 않는다 (불변식 R, 설계-03 §5).
    fn restore_file(
        &self,
        dest: &str,
        content: &[u8],
        meta: &FileMeta,
    ) -> Result<RestoreReport, PlatformError>;

    /// 되돌릴 자리 `place` 로 가는 길에 **따라 쓰면 안 되는 링크**가 있는가(이슈 #172 ①). 있으면 그 링크.
    ///
    /// 복원은 root 로 돈다. 사용자가 자기 폴더를 root 의 자리를 가리키는 링크로 바꿔 두면 제자리 복원이 그 링크를
    /// 따라 root 의 자리에 담아 둔 이름 · 바이트 · 소유자 · mode 를 쓴다 — 1.26.0 에서 쟀다(`/home/alice/bin` →
    /// `/etc/…` 에 alice 소유 4755 파일). root 가 단 링크(`/bin` → `usr/bin`)는 따라가 그 너머의 성분도 본다.
    /// 확인하지 못한 것은 `Err` 다 — '링크가 없다' 로 접지 않는다.
    ///
    /// 기본은 `None` 이다 — 시험 가짜, 그리고 Windows(접합점은 아직 보지 않는다 · 남는 한계).
    fn link_on_the_way(
        &self,
        _place: &str,
        _last: LastLink,
    ) -> Result<Option<LinkHit>, PlatformError> {
        Ok(None)
    }

    /// 꺼낼 폴더 `dir` 이 **이미 있으면** 지금 계정만 바꿀 수 있는 폴더인가, 그리고 그 **위 폴더**(없으면 가장 가까운
    /// 있는 위 폴더부터 뿌리까지 · 링크를 푼 실제 경로)를 root 와 지금 계정 밖의 사용자가 바꿀 수 없는가(이슈 #172) —
    /// 아니면 그 까닭. 가는 길의 링크는 [`PlatformWrite::link_on_the_way`] 가 묻는다. 없는 폴더는 쓰기 직전에
    /// [`PlatformWrite::make_extract_dir`] 가 만들고 이것을 다시 묻는다. 확인하지 못한 것은 `Err` 다.
    ///
    /// 기본은 `None` 이다 — 시험 가짜, 그리고 Windows(꺼내기 동작은 앞과 같다).
    fn extract_dir_problem(&self, _dir: &str) -> Result<Option<ExtractDirHit>, PlatformError> {
        Ok(None)
    }

    /// 꺼낼 폴더 `dir` 이 없으면 **만든다**(이슈 #172) — 꺼내기가 쓰기 직전에 부르고, 곧바로
    /// [`PlatformWrite::extract_dir_problem`] 을 폴더가 있는 꼴로 다시 묻는다. 첫 항목의 쓰기가 만들게 두면 그 물음과 첫
    /// 쓰기 사이에 남이 같은 이름의 폴더를 먼저 만들 수 있다(`/tmp` 같은 sticky 폴더 바로 아래). 이미 폴더가 있으면
    /// 그대로 둔다.
    ///
    /// 기본은 아무것도 하지 않는다 — 시험 가짜, 그리고 Windows(쓰기가 항목마다 만든다 · 앞과 같다).
    fn make_extract_dir(&self, _dir: &str) -> Result<(), PlatformError> {
        Ok(())
    }

    /// 격리할 파일을 **읽어 낸다. 아직 지우지 않는다.**
    ///
    /// 경로 하나만 받고 디렉터리를 훑지 않는다 — 이 모듈이 `read` 의 trait 을
    /// 재수출하지 않는 이유가 `remedy-apply` 의 **탐색**을 막는 것이고, 완전히
    /// 지정된 경로 하나를 여는 것은 탐색이 아니다 (불변식 P).
    fn quarantine_read(&self, path: &str) -> Result<(Vec<u8>, FileMeta), PlatformError>;

    /// 원본을 지운다.
    ///
    /// **백업이 끝나고 디스크에 내려간 뒤에만 부른다.** 설계-03 §5 의 실패 정책이
    /// "백업 중 실패 → 즉시 중단. 아직 아무것도 파괴되지 않았다" 인 것은 이 순서를
    /// 전제로 한다.
    fn destroy_file(&self, path: &str) -> Result<(), PlatformError>;

    /// 그 자리에 아직 있는가.
    ///
    /// **재기동한 실행기가 "내가 이미 지웠나" 를 묻는 자리다.** 크래시가 파괴와
    /// 저널 기록 사이에 오면 그 Action 은 수행됐는지 알 수 없고, 실제로 가서
    /// 보는 것 말고는 답할 방법이 없다.
    ///
    /// 계획에 적힌 경로 하나를 그대로 묻는 것이므로 **탐색이 아니다** (불변식 P).
    /// 경로를 재해석하지도, 환경 변수를 전개하지도 않는다.
    fn exists(&self, path: &str) -> bool;

    // ── 레지스트리 값 (P7) ────────────────────────────────────────
    //
    // 대상 표기는 `<하이브>\<키>\<값 이름>` 이다. 계획기가 증거에서 합치는 것과
    // 같은 모양이며, **마지막 조각이 값 이름**이다. 비어 있으면 (기본) 값이다 —
    // `...\shell\open\command\` 처럼 역슬래시로 끝나는 대상이 그것이다.

    /// 레지스트리 값 하나를 **읽어 낸다. 아직 바꾸지 않는다.**
    fn registry_read(&self, _target: &str) -> Result<RegistryValueBackup, PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 레지스트리를 읽지 않습니다",
            "this backend does not read the registry",
        )))
    }

    /// 값을 지운다. **백업이 디스크에 내려간 뒤에만 부른다.**
    fn registry_delete(&self, _target: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 레지스트리를 쓰지 않습니다",
            "this backend does not write the registry",
        )))
    }

    /// 값을 쓴다.
    ///
    /// 부분 편집(`strip`)과 기본값 복원이 **같은 문을 쓴다.** 값의 출처가
    /// 다를 뿐 하는 일은 같고, 문을 둘로 나누면 한쪽만 검사받는다.
    fn registry_write(
        &self,
        _target: &str,
        _value: &RegistryValueBackup,
    ) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 레지스트리를 쓰지 않습니다",
            "this backend does not write the registry",
        )))
    }

    /// 그 값이 아직 있는가. 재기동한 실행기가 묻는 자리다.
    fn registry_exists(&self, _target: &str) -> bool {
        false
    }

    // ── 재부팅 후 검증 예약 (설계-03 §8) ──────────────────────────
    //
    // **범용 "아무 항목이나 예약" 이 아니다.** 그런 문을 열면 이 바이너리가
    // 임의의 자동실행을 심을 수 있게 되고, 그것은 우리가 지우려는 바로 그
    // 능력이다. 여기 있는 것은 `remedy verify --run <id>` 하나뿐이고 이름도
    // 고정이다.
    //
    // 설계-03 §8 의 **자기 흔적 규칙** 셋을 아래 메서드들이 나눠 진다.
    //
    // 1. 고정된 식별 가능한 이름 — [`SCHEDULED_VERIFY_NAME`]
    // 2. 검증 직후 스스로 제거 — [`cancel_scheduled_verify`] · 실행 직전의 삭제는
    //    [`VerifySite::removed_by`] 가 누가 하는지 밝힌다
    // 3. 감사 로그에 자기 항목으로 기록 — [`scheduled_verify_site`] 가 자리를
    //    밝히고 호출자(CLI)가 저널에 남긴다

    /// **이 기계에서** 재부팅 뒤 검증을 예약할 수 있는가. 아니면 그 이유.
    ///
    /// 승인 **전에** 묻는다. 계획 화면이 *"재시작하면 한 번 더 검사합니다"* 를
    /// 약속할지 사실대로 말할지를 이것이 정한다 — 예약을 시도해 보고서야 알면
    /// 이미 승인이 끝난 뒤다. 리눅스가 예약하지 못하면서 약속하던 것이 그 자리다
    /// (P12, `hexcfg-r1` 채점 5 에서 실측).
    ///
    /// **부수 효과가 없어야 한다.** 쓰기를 시험 삼아 해 보지 않는다 — 묻는 것만으로
    /// 흔적이 생기면 규칙 (2) 를 어긴다. 쓸 수 있는가는 **써 보지 않고 알 수 있는
    /// 만큼만** 잰다(리눅스는 마운트 표). 그 너머의 실패는 예약하는 순간 오류로
    /// 드러난다.
    fn verify_after_reboot_support(&self) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 재부팅 후 검증을 예약하지 않습니다",
            "this backend does not schedule verification after reboot",
        )))
    }

    /// 예약이 앉는 자리와 그것을 지우는 주체. 예약하지 않는 백엔드는 `None`.
    fn scheduled_verify_site(&self) -> Option<VerifySite> {
        None
    }

    /// 재부팅 뒤 한 번 `remedy verify` 를 돌리도록 예약한다.
    ///
    /// `exe` 는 지금 도는 바이너리의 경로다. **플랫폼이 `current_exe()` 를
    /// 스스로 부르지 않는다** — 시험이 다른 경로를 넣어 확인할 수 있어야 하고,
    /// 무엇을 예약하는지가 호출자에게 보여야 한다.
    ///
    /// # `plugin` 이 인자인 이유
    ///
    /// 이 자리는 한동안 `verify --run <id>` 만 심었다. **그 명령은 실행되지
    /// 않는다** — `verify` 는 `--plugin` 을 필수로 받고, 없으면 사용법 오류로
    /// 즉시 끝난다. RunOnce 는 콘솔 없이 돌고 OS 가 항목을 먼저 지우므로
    /// **아무 흔적도 남지 않았다** (2026-08-28 v1 점검에서 실측).
    ///
    /// 단위 시험이 이것을 놓친 이유는 **값을 쓰는지**만 쟀기 때문이다. 그 값이
    /// **실행 가능한 명령인지**는 아무도 묻지 않았다.
    ///
    /// `state_dir` 은 기본값이 아닐 때만 준다 — `verify --run` 이 그 아래에서
    /// 승인된 계획을 찾는다.
    fn schedule_verify_after_reboot(
        &self,
        _run_id: &str,
        _exe: &std::path::Path,
        _plugin: &std::path::Path,
        _state_dir: Option<&std::path::Path>,
        _lang: remedy_sdk::i18n::Lang,
    ) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 재부팅 후 검증을 예약하지 않습니다",
            "this backend does not schedule verification after reboot",
        )))
    }

    /// 그 예약을 지운다. **이미 없으면 성공이다** — Windows 는 RunOnce 항목을
    /// 실행 *직전에* 지우므로, 정상 경로에서는 이 호출이 지울 것을 찾지 못한다.
    /// 그것이 실패가 아니라 정상이다.
    ///
    /// **예약을 아예 하지 않는 백엔드도 성공이다.** 지울 것이 없다는 뜻이고, 그것이
    /// 이 함수가 바라는 상태 그 자체다. 앞서 `Unsupported` 를 내던 탓에 리눅스의
    /// **모든** `verify` 회차가 *"주의: 재평가 예약을 지우지 못했다"* 를 찍었다 —
    /// 애초에 예약하지 않는 기계에 대고 매번 하는 헛경고였다 (실측 2026-09-07).
    ///
    /// 예약하는 쪽([`Self::schedule_verify_after_reboot`])과 묻는 쪽
    /// ([`Self::scheduled_verify`])은 그대로 `Unsupported` 다. 그 둘은 *"할 수 없다"*·
    /// *"모른다"* 가 답이지만, 지우기는 **이미 그렇게 되어 있다** 가 답이다.
    fn cancel_scheduled_verify(&self) -> Result<(), PlatformError> {
        Ok(())
    }

    /// 지금 예약이 걸려 있는가. 걸려 있으면 그 명령줄.
    fn scheduled_verify(&self) -> Result<Option<String>, PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 재부팅 후 검증을 예약하지 않습니다",
            "this backend does not schedule verification after reboot",
        )))
    }

    /// 보안 제품 예외 목록 **전체**를 읽어 낸다 (설계-02 §9).
    ///
    /// # 왜 한 항목이 아니라 전체인가
    ///
    /// 백업이 부분 diff 면 복원이 "지금 목록에 이것을 더한다" 가 된다. 그런데
    /// 복원을 요청했다는 것은 **우리 판정이 틀렸다고 본다는 뜻**이고, 그렇다면
    /// 우리가 손댄 뒤의 목록을 기준으로 삼을 이유가 없다. 변경 전 목록 전체를
    /// 그대로 되돌린다.
    fn av_exclusions_read(&self) -> Result<Vec<AvExclusion>, PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 예외 목록을 읽지 않습니다",
            "this backend does not read the exclusion list",
        )))
    }

    /// 예외 목록 전체를 되돌린다. **지금 있는 것을 지우고 백업본으로 바꾼다.**
    fn av_exclusions_write(&self, _want: &[AvExclusion]) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 예외 목록을 쓰지 않습니다",
            "this backend does not write the exclusion list",
        )))
    }

    // ── 파일 계열 (P7) ────────────────────────────────────────────

    /// 재부팅 때 지우도록 예약한다.
    ///
    /// 지금 잠겨 있는 파일을 다루는 유일한 방법이다. **덮어쓰지 않고 덧붙인다** —
    /// 이 큐에는 다른 설치 관리자가 예약해 둔 항목이 함께 있고, 통째로 쓰면
    /// 그것들이 사라진다.
    ///
    /// 예약은 파괴가 아니다. 그래서 이 Op 의 결과는 "지웠다" 가 아니라
    /// **"재부팅이 필요하다"** 로 보고된다.
    fn schedule_delete_on_reboot(&self, _path: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 재부팅 삭제를 예약하지 않습니다",
            "this backend does not schedule delete-on-reboot",
        )))
    }

    /// 그 경로에 걸린 재부팅 삭제 예약을 **취소한다.**
    ///
    /// # 복원이 이것을 부르는 이유
    ///
    /// 예약은 파괴가 아니라 **미뤄 둔 파괴**다. 파일을 되돌려 놓고 예약을 그대로
    /// 두면 다음 재부팅이 그것을 다시 지운다 — 사람은 복원에 성공했다고 보고
    /// 받고, 다음 날 파일이 없다. 왕복이 원본을 복원한다는 P7 의 완료 조건이
    /// 그 시점에 거짓이 된다.
    ///
    /// **되돌리는 그 경로만** 건드린다. 큐에는 다른 설치 관리자가 넣어 둔 항목이
    /// 함께 있고, 통째로 비우면 그것들이 사라진다.
    ///
    /// 예약이 없으면 성공이다. "없앨 것이 없었다" 와 "없앴다" 는 결과가 같다.
    fn cancel_delete_on_reboot(&self, _path: &str) -> Result<(), PlatformError> {
        Ok(())
    }

    /// 대체 데이터 스트림 하나를 읽어 낸다. **호스트 파일은 건드리지 않는다.**
    ///
    /// 대상 표기는 `<경로>:<스트림 이름>` 이다.
    fn stream_read(&self, _target: &str) -> Result<Vec<u8>, PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 대체 스트림을 읽지 않습니다",
            "this backend does not read alternate streams",
        )))
    }

    /// 대체 데이터 스트림 하나를 지운다. 호스트 파일은 남는다.
    fn stream_delete(&self, _target: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 대체 스트림을 지우지 않습니다",
            "this backend does not delete alternate streams",
        )))
    }

    /// 바로가기의 **인자만** 지운다. 대상·작업 폴더·아이콘은 그대로다.
    ///
    /// 변환은 순수 함수([`strip_shortcut_arguments`])이고 파일 읽기·쓰기만
    /// 여기서 한다. "임의 바이트를 임의 경로에 쓴다" 는 원시 동작을 경계 밖으로
    /// 내보내지 않기 위해서다 — 그것이 있으면 이 trait 이 막는 것이 없어진다.
    ///
    /// # `expect` — 계획이 본 인자
    ///
    /// **수집과 실행 사이에 파일이 바뀔 수 있다.** 그 사이에 사용자가 정당한
    /// 인자를 붙였다면, 지금 있는 것을 그냥 떼는 것은 계획에 없는 파괴다.
    /// `text_config.remove_line` 이 줄 번호와 내용을 둘 다 맞춰 보는 것과 같은
    /// 이유다 — 어긋나면 아무것도 하지 않고 실패한다.
    ///
    /// 인자가 이미 없으면 목표 상태가 이루어진 것이므로 성공이다(재기동).
    fn shortcut_strip_args(&self, _path: &str, _expect: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 바로가기를 고치지 않습니다",
            "this backend does not edit shortcuts",
        )))
    }

    // ── 설정 계열 (P7) ────────────────────────────────────────────

    /// 지울 줄을 **읽어 낸다. 아직 지우지 않는다.**
    ///
    /// 줄 번호는 사람이 보는 것과 같은 1부터다 (수집기와 같은 규약).
    fn text_line_read(&self, _path: &str, _line_no: u32) -> Result<String, PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 줄을 읽지 않습니다",
            "this backend does not read lines",
        )))
    }

    /// 줄 하나를 지운다. **줄 번호와 내용이 둘 다 맞아야 한다.**
    ///
    /// 번호만 보면 수집과 실행 사이에 파일이 바뀌었을 때 **엉뚱한 줄**을 지운다.
    /// 내용만 보면 같은 줄이 여럿일 때 어느 것인지 정해지지 않는다. 둘 다
    /// 요구하면 파일이 달라졌을 때 **아무것도 하지 않고 실패**한다 — 설정
    /// 파일에서 그것이 옳은 실패다.
    fn text_line_remove(
        &self,
        _path: &str,
        _line_no: u32,
        _expect: &str,
    ) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 줄을 지우지 않습니다",
            "this backend does not remove lines",
        )))
    }

    /// 지웠던 줄을 되돌린다. 그 번호의 줄이 이미 그 줄이면 넣지 않는다 — 복원은 멱등해야 한다.
    fn text_line_restore(
        &self,
        _path: &str,
        _line_no: u32,
        _line: &str,
    ) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 줄을 되돌리지 않습니다",
            "this backend does not restore lines",
        )))
    }

    /// 구조적 설정에서 키 하나를 지운다.
    fn structured_remove_key(&self, _path: &str, _key_path: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 설정을 고치지 않습니다",
            "this backend does not edit config files",
        )))
    }

    /// 구조적 설정의 키에 값을 쓴다. **값의 출처는 카탈로그뿐이다** (설계-03 §2).
    fn structured_set_key(
        &self,
        _path: &str,
        _key_path: &str,
        _value: &str,
    ) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 설정을 고치지 않습니다",
            "this backend does not edit config files",
        )))
    }

    // ── 디렉터리 (P7) ─────────────────────────────────────────────

    /// 이 자리가 디렉터리인가. **백업 종류를 대상의 모양이 고른다** —
    /// `browser_ext.remove` 는 디렉터리(Chromium)일 수도 파일(`.xpi`)일 수도
    /// 있고, 그것을 Op 이름으로 추측하면 카탈로그와 갈라진다.
    fn is_dir(&self, _path: &str) -> bool {
        false
    }

    /// 디렉터리 하나를 통째로 **읽어 낸다. 아직 지우지 않는다.**
    ///
    /// 돌려주는 것은 `(본문을 이어 붙인 바이트, 목차)` 다. 컨테이너 엔트리는
    /// 하나가 하나이므로(Action 하나 = 엔트리 하나) 여러 파일을 한 엔트리에
    /// 담아야 하고, 목차가 없으면 되돌릴 때 어디서 끊을지 알 수 없다.
    /// 형식은 [`DirIndex`] 를 보라.
    fn dir_read(&self, _path: &str) -> Result<(Vec<u8>, DirIndex), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 디렉터리를 읽지 않습니다",
            "this backend does not read directories",
        )))
    }

    /// 디렉터리와 그 하위를 지운다. **백업이 디스크에 내려간 뒤에만 부른다.**
    fn dir_destroy(&self, _path: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 디렉터리를 지우지 않습니다",
            "this backend does not delete directories",
        )))
    }

    /// 담아 둔 디렉터리를 그 자리에 되돌린다.
    fn dir_restore(
        &self,
        _path: &str,
        _content: &[u8],
        _index: &DirIndex,
    ) -> Result<RestoreReport, PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 디렉터리를 되돌리지 않습니다",
            "this backend does not restore directories",
        )))
    }

    // ── 예약 작업 (P7) ────────────────────────────────────────────
    //
    // 대상 표기는 **등록 경로**다 (`\Microsoft\Windows\Locust`). 정의 파일
    // 경로가 아닌 이유는 두 가지다 — 정의 파일은 `%SystemRoot%\System32\Tasks`
    // 아래에 있어 보호 목록에 걸리고, 작업의 정체성은 파일이 아니라 등록
    // 경로이기 때문이다 (레지스트리 값에서 대상이 `<하이브>\<키>\<값>` 인 것과
    // 같다).

    /// 정의를 **읽어 낸다. 아직 바꾸지 않는다.**
    ///
    /// 두 번째 값은 본문 밖에 있는 것이다 — systemd 의 활성화 링크가 거기 실린다
    /// ([`PersistenceIndex`]). Windows 는 정의 XML 하나가 전부라 비어 있다.
    fn persistence_read(&self, _id: &str) -> Result<(Vec<u8>, PersistenceIndex), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 지속성 항목을 읽지 않습니다",
            "this backend does not read persistence entries",
        )))
    }

    /// 그 작업이 아직 등록돼 있는가. 재기동한 실행기가 묻는 자리다.
    ///
    /// `at` 은 [`Self::persistence_disable`] 과 같다. 항목이 **파일 안의 줄**이면(cron) 번호가 아니라 계획이 본 그
    /// 줄이 파일 어딘가에 아직 있는가를 답한다 — 번호만 보면 그 사이에 파일이 짧아졌을 때 줄이 남았는데 없다고 한다.
    /// `at` 이 없으면 그 번호에 줄이 있는가를 답한다 — 실행기의 끄기는 둘을 함께 묻는다(`remedy-apply`).
    fn persistence_exists(&self, _id: &str, _at: Option<&LineAt>) -> bool {
        false
    }

    /// 비활성으로 바꾼다. 정의는 남는다.
    ///
    /// `at` 은 항목이 **파일 안의 줄**일 때만 온다 (cron). 그때는 번호만으로
    /// 고치지 않고 내용까지 대조한다 — 수집과 실행 사이에 파일이 바뀌면 그
    /// 번호가 다른 내용일 수 있고, 엉뚱한 줄을 주석 처리하면 **정상 작업이
    /// 조용히 멈춘다.**
    fn persistence_disable(&self, _id: &str, _at: Option<&LineAt>) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 지속성 항목을 고치지 않습니다",
            "this backend does not edit persistence entries",
        )))
    }

    /// 등록을 지운다. `at` 은 [`Self::persistence_disable`] 과 같다.
    fn persistence_delete(&self, _id: &str, _at: Option<&LineAt>) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 지속성 항목을 지우지 않습니다",
            "this backend does not delete persistence entries",
        )))
    }

    /// 담아 둔 정의로 다시 등록한다.
    ///
    /// **곁가지까지 되돌린다.** 유닛 파일만 쓰고 링크를 빠뜨리면 그 유닛은
    /// 꺼진 채로 돌아오고, 사용자는 복원이 됐다고 믿는다.
    fn persistence_restore(
        &self,
        _id: &str,
        _content: &[u8],
        _index: &PersistenceIndex,
    ) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 지속성 항목을 되돌리지 않습니다",
            "this backend does not restore persistence entries",
        )))
    }

    // ── 신뢰 저장소의 인증서 파일 (P12) ───────────────────────
    //
    // Windows 인증서는 레지스트리 키 하나라 아래 `registry_key_*` 를 쓴다.
    // **Linux 인증서는 파일이고, 파일을 지워도 신뢰가 사라지지 않는다.**
    //
    // 실측(WSL Ubuntu 24.04): `/usr/share/ca-certificates/**.crt` 를 지워도
    // `/etc/ssl/certs/ca-certificates.crt` 번들에 그 인증서가 그대로 남는다.
    // TLS 검사는 그 번들을 읽는다 — 즉 **파일 삭제만으로는 치료가 되지 않는다.**
    // 그래서 이 가족이 따로 있다. `destroy_file` 로 대신할 수 없다.
    //
    // 어느 문을 쓸지는 `service_*`·`persistence_*` 와 같은 규칙으로 고른다:
    // **대상의 모양**이 고른다 (설계-09 P12 결정 6과 같은 원리).

    /// 인증서 파일을 **읽어 낸다. 아직 지우지 않는다.**
    ///
    /// 목차가 없다 — 인증서 파일은 바이트가 전부다. 소유자·모드는 배포판이
    /// 정하는 값(`root:root 0644`)이고, 되살릴 때 `update-ca-certificates`
    /// 가 다시 만드는 것은 번들이지 이 파일의 메타데이터가 아니다.
    fn cert_read(&self, _path: &str) -> Result<Vec<u8>, PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 인증서 파일을 읽지 않습니다",
            "this backend does not read certificate files",
        )))
    }

    /// 인증서가 그 자리에 있는가.
    fn cert_exists(&self, _path: &str) -> bool {
        false
    }

    /// 인증서 파일을 지우고 **신뢰 저장소를 다시 만든다.**
    ///
    /// 둘이 한 연산인 이유는 위 주석에 있다 — 파일만 지우면 번들에 남는다.
    fn cert_delete(&self, _path: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 인증서 파일을 지우지 않습니다",
            "this backend does not delete certificate files",
        )))
    }

    /// 인증서 파일을 되돌리고 **신뢰 저장소를 다시 만든다.**
    ///
    /// 지울 때와 대칭이다. 파일만 되돌리면 번들에 없는 채로 남아 **복원했다는
    /// 보고가 사실이 아니게 된다.**
    fn cert_restore(&self, _path: &str, _content: &[u8]) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 인증서 파일을 되돌리지 않습니다",
            "this backend does not restore certificate files",
        )))
    }

    // ── 레지스트리 키 하위 트리 (P8) ──────────────────────────
    //
    // 값 하나가 아니라 **키와 그 아래 전부**다. `registry.delete_key` 만이
    // 아니라 `cert_store.remove`·`service.*` 도 이 문을 쓴다 — 인증서는
    // `SystemCertificates\<저장소>\Certificates\<지문>` 키 하나이고, 서비스
    // 정의는 `Services\<이름>` 키 하나다. 셋이 같은 기계를 쓰면 백업·복원의
    // 정확성을 한 곳에서만 지키면 된다.

    /// 키와 그 하위 전부를 **읽어 낸다. 아직 지우지 않는다.**
    ///
    /// 돌려주는 것은 `(값들을 이어 붙인 바이트, 목차)` 다 — [`DirIndex`] 와
    /// 같은 이유로 같은 모양이다.
    fn registry_key_read(&self, _key: &str) -> Result<(Vec<u8>, RegKeyIndex), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 레지스트리 키를 읽지 않습니다",
            "this backend does not read registry keys",
        )))
    }

    /// 키와 그 하위를 지운다. **백업이 디스크에 내려간 뒤에만 부른다.**
    fn registry_key_delete(&self, _key: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 레지스트리 키를 지우지 않습니다",
            "this backend does not delete registry keys",
        )))
    }

    /// 담아 둔 키를 그 자리에 되돌린다.
    fn registry_key_restore(
        &self,
        _key: &str,
        _content: &[u8],
        _index: &RegKeyIndex,
    ) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 레지스트리 키를 되돌리지 않습니다",
            "this backend does not restore registry keys",
        )))
    }

    /// 그 키가 아직 있는가. 재기동한 실행기가 묻는 자리다.
    fn registry_key_exists(&self, _key: &str) -> bool {
        false
    }

    // ── 프로세스 (P8) ─────────────────────────────────────────

    /// 술어가 지목하는 프로세스를 찾는다.
    ///
    /// # 왜 이것만이 실행기의 열거인가
    ///
    /// 설계-04 §1 은 `apply` 가 임의 열거 능력을 갖지 못하게 한다. 그런데
    /// **PID 는 계획에 들어갈 자리가 없다** — 계획 시점과 실행 시점 사이에
    /// 바뀌기 때문이다(설계-03 §1). 그래서 대상은 술어로 고정되고, 그 술어를
    /// 해소하는 이 한 문만 열어 둔다. 인자로 술어를 받고 맞는 것만 돌려주므로
    /// "아무거나 열거한다" 가 되지 않는다.
    fn processes_matching(&self, _p: &KillPredicate) -> Result<Vec<Target>, PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 프로세스를 찾지 않습니다",
            "this backend does not look for processes",
        )))
    }

    /// 지목된 프로세스들의 **자손**을 같은 스냅샷에서 찾는다.
    ///
    /// `include_descendants: true` 일 때만 불린다 (설계-03 §2).
    ///
    /// # 왜 실행기가 아니라 백엔드가 걷는가
    ///
    /// 부모 지도와 대상의 세부는 **같은 스냅샷에서** 나와야 한다. 실행기가
    /// 부모 목록을 따로 묻고 세부를 또 묻으면 그 사이에 목록이 바뀌고, 지도와
    /// 세부가 서로 다른 세상을 가리킨다.
    ///
    /// # 못 하면 빈 목록이 아니라 오류다
    ///
    /// 걷지 못하는 백엔드가 `Ok(vec![])` 을 돌려주면 계획이 켠
    /// `include_descendants` 가 **조용히 무시된다** — "자손이 없다" 와 "자손을
    /// 못 봤다" 가 같은 값이 된다 (설계-00 §5-1).
    fn process_descendants(&self, _roots: &[u32]) -> Result<Vec<Target>, PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 프로세스 계보를 걷지 않습니다",
            "this backend does not walk process lineage",
        )))
    }

    /// 임계 프로세스의 진짜 실행 파일 자리 — 실행기가 지목된 프로세스를 끝내지 않을지 가르는 자리다
    /// ([`remedy_sdk::catalog::is_critical_process`]). 기본은 이 기계의 OS 가 알려 준 값([`crate::critical_process_paths`])이다.
    fn critical_process_paths(&self) -> Vec<String> {
        crate::critical_process_paths()
    }

    /// 지목된 프로세스를 **한 번에** 종료한다. 되돌릴 수 없다.
    ///
    /// # 왜 하나씩이 아닌가
    ///
    /// 설계-03 §2 가 고정한 실행 규칙은 `해소 → 전부 정지 → 전부 종료 → 재평가`
    /// 다. 하나씩 죽이면 워치독 쌍에서 진다 — A 를 죽이는 사이 B 가 A 를
    /// 되살린다. **집합을 한 번에 넘기는 것만으로도 창이 좁아진다.** 하나마다
    /// 문을 여는 것과 한 번 여는 것의 차이가 그 창이다.
    ///
    /// 정지(suspend)는 이 코어가 하지 못한다 — 설계-01 D13 이 그 강등을
    /// 결정했고, 실행기가 그 사실을 **저널에 적는다.** 없는 능력을 코드가
    /// 조용히 건너뛰면 감사에서 규칙이 다 돈 것처럼 읽힌다.
    fn process_kill(&self, _pids: &[u32]) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 프로세스를 종료하지 않습니다",
            "this backend does not terminate processes",
        )))
    }

    // ── 서비스 (P8) ───────────────────────────────────────────
    //
    // 대상 표기는 **정의 키**다 (`HKLM\SYSTEM\CurrentControlSet\Services\<이름>`).
    // 서비스 이름만 적지 않는 이유는 예약 작업과 같다 — 보호 목록 대조와 G6 의
    // 상한 판정이 모양을 보고 갈리고, 이름 하나짜리 문자열은 그 어느 쪽에도
    // 걸리지 않는다.

    /// 지금 돌고 있는가. `service.stop` 의 멱등성이 여기 걸린다.
    fn service_running(&self, _target: &str) -> bool {
        false
    }

    /// 정지시킨다. **정의는 남는다.**
    fn service_stop(&self, _target: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 서비스를 정지시키지 않습니다",
            "this backend does not stop services",
        )))
    }

    /// 시작 유형을 `disabled` 로 바꾼다.
    fn service_disable(&self, _target: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 서비스를 고치지 않습니다",
            "this backend does not edit services",
        )))
    }

    /// 이 자리를 담은 서비스에 **SCM 의 지울 표시가 남았는가**(2026-11-25).
    ///
    /// `path` 는 서비스 정의 키이거나 그 아래 자리다(복원 항목의 원래 자리도 받는다). 서비스 정의 키 밖이면
    /// `Ok(false)` 다.
    ///
    /// 서비스를 지워도 그 서비스에 열린 핸들이 있거나 서비스가 아직 돌면 SCM 은 정의 키에 지울 표시
    /// (`DeleteFlag`)만 남기고 삭제를 미룬다. 핸들이 닫히거나 다시 시작할 때 키를 하위 키째 지운다 — **그 사이에
    /// 되돌려 쓴 값도 함께 사라진다**(2026-11-25 랩: 복원 0 · 3건 뒤 핸들이 닫히자 키가 사라졌다).
    ///
    /// **읽지 못한 것을 '없다' 로 접지 않는다** — 그것이 `Err` 다. 이 백엔드에는 그런 개념이 없어 늘 `false` 다.
    fn service_delete_pending(&self, _path: &str) -> Result<bool, PlatformError> {
        Ok(false)
    }

    /// 등록을 지운다.
    fn service_delete(&self, _target: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 서비스를 지우지 않습니다",
            "this backend does not delete services",
        )))
    }

    /// 실패 시 복구 동작을 지운다.
    ///
    /// **이것을 남긴 채 프로세스를 죽이면 SCM 이 되살린다** — 그래서 이 Op 은
    /// 실행 순서 1단계다 (설계-03 §2).
    fn service_clear_recovery(&self, _target: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 복구 동작을 지우지 않습니다",
            "this backend does not clear recovery actions",
        )))
    }

    // ── 시스템 복원 지점 (P8) ─────────────────────────────────

    /// 이 디렉터리 안에 **신뢰 서명된 파일**이 있는가.
    ///
    /// # 왜 확인할 수 없으면 거부인가
    ///
    /// 재귀 삭제가 노리는 실패는 "악성코드가 정상 프로그램 폴더에 떨어졌고,
    /// 그 폴더를 통째로 지워 정상 프로그램을 부수는 것" 이다. 서명은 그것을
    /// 가르는 신호다.
    ///
    /// **이 기본 구현에는 서명을 검증할 수단이 없다.** Windows 백엔드는
    /// `remedy-wintrust` 로 이 함수를 덮어쓰지만(`windows.rs`), 그것이 없는
    /// 백엔드는 판정을 세울 수 없다. `FileRecord.signature` 가 같은 구분을
    /// 쓴다 — 수집기가 채우되 **`None` 을 "서명 없음" 으로 읽으면 서명된
    /// 악성코드 예외가 조용히 무력해진다**고 적어 두었다. 같은 논리가 여기에도
    /// 적용된다 — "확인하지 못했다" 를 "없다" 로 읽으면 이 가드는 존재하지
    /// 않는 것이다.
    ///
    /// 그래서 기본값은 성공이 아니라 **오류**다. 실행기가 그것을 거부로 옮긴다.
    ///
    /// # 한 번 훑으며 둘을 본다
    ///
    /// 신뢰 서명(조건 3)과 **규모 상한**(설계-03 §4 — 하위 항목 수·깊이)을
    /// 함께 판정한다. 두 번 훑으면 그 사이에 트리가 바뀔 수 있고 I/O 도 두
    /// 배다.
    ///
    /// 상한을 넘으면 `Err` 다. 세다가 멈췄으므로 정확한 수는 모르고 알 필요도
    /// 없다 — **지울 수 없다는 것만 알면 된다.**
    fn survey_recursive_target(
        &self,
        _dir: &str,
        _max_children: u32,
        _max_depth: u32,
    ) -> Result<Vec<String>, PlatformError> {
        // **리눅스는 이 메서드를 구현하지 않는다.** 그래서 이 문구가 실제로
        // `refusal_before_backup` 의 사유에 실려 종료 코드 5 로 나간다.
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 코어에는 서명을 검증할 수단이 없습니다",
            "this core has no way to verify signatures",
        )))
    }

    /// 복원 지점을 만들어 **본다.**
    ///
    /// **대체재가 아니라 추가 안전망이다** (설계-00 §5-2). 실패해도 치료는
    /// 진행된다 — 격리 컨테이너가 본래의 되돌리기 수단이고, 복원 지점은 그
    /// 위에 얹는 것이다. 실패를 치명적으로 다루면 복원 지점을 못 만드는
    /// 환경(서비스 꺼짐·보호 비활성)에서 치료 자체가 막힌다.
    fn create_restore_point(&self, _label: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(remedy_sdk::i18n::t(
            "이 백엔드는 복원 지점을 만들지 않습니다",
            "this backend does not create restore points",
        )))
    }
}

/// 담아 둔 레지스트리 키의 목차.
///
/// [`DirIndex`] 와 같은 이유로 같은 모양이다 — Action 하나에 엔트리 하나이므로
/// 하위 전체가 엔트리 **하나**에 들어가고, 어디서 끊는지를 목차가 말한다.
/// 본문은 `values` 순서대로 이어 붙인 값 바이트다.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RegKeyIndex {
    /// 루트 기준 상대 키 경로. 빈 문자열이 루트 자신이다.
    ///
    /// **빈 하위 키도 적는다.** 값이 하나도 없는 키는 값 목록에 흔적을 남기지
    /// 않고, 그러면 복원된 트리가 원래 모습이 아니다.
    pub keys: Vec<String>,
    pub values: Vec<RegValueEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RegValueEntry {
    /// 루트 기준 상대 키 경로. 빈 문자열이면 루트 자신의 값이다.
    pub key: String,
    /// 값 이름. 빈 문자열이 (기본) 값이다.
    pub name: String,
    pub vtype: u32,
    pub size: u64,
}

/// 상대 키 경로가 **루트 안에 머무는가** (불변식 R).
///
/// 목차는 컨테이너에서 온다. 변조되면 `..\..\..` 하나로 임의 키 쓰기가 되고,
/// 그것은 복원이 아니라 설치다. 헤더 AAD 가 변조를 잡지만 탐지에만 기대지 않는다.
pub fn reg_rel_is_contained(rel: &str) -> bool {
    if rel.is_empty() {
        return true; // 루트 자신.
    }
    if rel.starts_with('\\') || rel.ends_with('\\') || rel.contains('/') {
        return false;
    }
    rel.split('\\')
        .all(|p| !p.is_empty() && p != "." && p != "..")
}

/// 무엇을 종료할 것인가. **PID 가 아니라 술어다** (설계-03 §1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KillPredicate {
    /// 이미지 경로 완전 일치 (대소문자 무시).
    pub image_path: Option<String>,
    /// 명령줄 부분 일치.
    pub cmdline_contains: Option<String>,
}

impl KillPredicate {
    /// 술어가 비어 있는가. **비면 모든 프로세스가 맞는다.**
    pub fn is_empty(&self) -> bool {
        self.image_path.is_none() && self.cmdline_contains.is_none()
    }
}

/// 술어가 실제로 지목한 프로세스 하나.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub pid: u32,
    pub image_path: String,
    pub cmdline: String,
}

/// 지속성 항목의 **되돌릴 때 필요한 곁가지** (설계-09 P12 결정 5).
///
/// # 왜 본문만으로는 안 되는가
///
/// Windows 예약 작업은 정의 XML 하나가 그 작업의 전부라 곁가지가 없다. systemd 는
/// 다르다 — **활성화는 유닛 파일 안에 없고 `<target>.wants/` 아래의 링크다.**
/// 유닛 파일만 되살리면 그 유닛은 **꺼진 채로** 돌아온다.
///
/// [`DirIndex`] 가 디렉터리 백업의 목차인 것과 같은 자리이고, 같은 길로 흐른다 —
/// `persistence_read` 가 내고 격리 엔트리의 `meta` 에 실려 `persistence_restore`
/// 로 돌아온다.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PersistenceIndex {
    /// 이 항목을 가리키던 활성화 링크. 절대 경로다.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<String>,
    /// 링크 경로 → 담을 때 그 링크가 가리키던 문자열(`readlink`). 되돌릴 때 이 문자열 그대로 단다 — 유닛
    /// 경로로 달면 merged /usr 인 Debian 12 에서 `/usr/lib/…` 를 가리키던 링크가 `/lib/…` 로 돌아왔다
    /// (이슈 #166 ⑤ · 1.25.3 · 같은 파일이지만 다른 문자열). 칸이 없으면(그 전의 격리물 · 읽지 못한
    /// 링크) 유닛 경로로 단다 — 1.25.3 과 같다. 비면 쓰지 않으므로 cron · Windows 의 `meta` 는 전과 같은
    /// 바이트다.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub link_targets: std::collections::BTreeMap<String, String>,
    /// 유닛 파일의 소유자(이슈 #172 ①). 사용자 유닛(`~/.config/systemd/user`)은 그 사용자의 것인데, 지운 뒤 root
    /// 가 다시 쓰면 root 소유로 돌아와 그 사용자가 자기 유닛을 고치지도 끄지도 못한다. 칸이 없으면(1.26.0 까지의
    /// 격리물 · 읽지 못함) 소유자를 바꾸지 않는다 — 1.26.0 과 같다.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<Owner>,
    /// 링크 경로 → 담을 때 **그 링크 자체**의 소유자. 복원이 새로 단 링크에만 쓴다(이미 있던 링크는 그대로 둔다).
    ///
    /// 두 칸 모두 비면 쓰지 않으므로 cron · Windows 의 `meta` 는 전과 같은 바이트다.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub link_owners: std::collections::BTreeMap<String, Owner>,
}

/// 파일 · 링크 하나의 POSIX 소유자.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
}

/// 지속성 항목이 **파일 안의 줄**일 때 그 자리 (cron).
///
/// # 번호와 내용을 함께 든다
///
/// 번호만이면 수집과 실행 사이에 파일이 바뀌었을 때 엉뚱한 줄을 고치고, 내용만
/// 이면 같은 줄이 여럿일 때 정해지지 않는다 — `text_config.remove_line` 과 같은
/// 규약이다 (설계-03 §2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LineAt {
    pub line_no: u32,
    pub line: String,
}

/// 담아 둔 디렉터리의 목차.
///
/// # 왜 별도 형식이 필요한가
///
/// 컨테이너는 **Action 하나에 엔트리 하나**다. 디렉터리를 파일마다 엔트리로
/// 쪼개면 저널의 `seq → entry_id` 대응이 1:N 이 되고, 복원 화면의 `--entry`
/// 선택과 "이 Action 의 백업" 이라는 개념이 함께 무너진다. 그래서 하위 전체를
/// 엔트리 **하나**에 담고, 어디서 끊는지를 이 목차가 말한다.
///
/// 본문은 `files` 순서대로 이어 붙인 바이트다. base64 로 감싸지 않는 이유는
/// 33% 가 그대로 격리소 용량이 되기 때문이고, 목차만 JSON 이면 충분하다.
///
/// `dirs` 가 따로 있는 이유: **빈 디렉터리는 파일 목록에 흔적을 남기지 않는다.**
/// 확장의 `_metadata` 처럼 비어 있는 자리가 복원에서 사라지면 그 확장은 원래
/// 모습이 아니다.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DirIndex {
    /// 루트 기준 상대 경로. 구분자는 언제나 `/` — 백업한 OS 와 되돌리는 OS 가
    /// 다를 수 있고, 그때 `\` 는 파일 이름의 일부가 된다.
    pub dirs: Vec<String>,
    pub files: Vec<DirEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DirEntry {
    pub rel: String,
    pub size: u64,
    #[serde(default)]
    pub meta: FileMeta,
}

/// 이 대상이 예약 작업의 등록 경로인가.
///
/// 파일 경로(`C:\...`)·UNC(`\\서버\공유`)·레지스트리(`HKLM\...`)와 겹치지 않게
/// **역슬래시 하나로 시작**하는 것만 작업으로 본다.
pub fn is_task_target(target: &str) -> bool {
    target.starts_with('\\') && !target.starts_with("\\\\")
}

/// 작업 이름이 안전한가. 문제가 있으면 그 이유.
///
/// # 두 가지를 막는다
///
/// **경로 탈출** — 등록 경로는 `%SystemRoot%\System32\Tasks\<id>` 로 풀린다.
/// `..` 이 섞이면 그것은 임의 파일 읽기이고, 되돌릴 때는 임의 파일 쓰기다.
///
/// **스위치 주입** — `schtasks.exe` 의 스위치 문자는 `/` 다. 이름에 `/` 가 있으면
/// `/TN "\a /Delete /TN \b"` 같은 값이 인자 하나로 넘어가도 CRT 파싱을 거친 뒤
/// 스위치로 읽힐 여지가 남는다. 이름에 `/` 가 정당하게 들어갈 일은 없으므로
/// 통째로 막는 편이 확실하다.
pub fn task_id_problem(id: &str) -> Option<&'static str> {
    use remedy_sdk::i18n::t;
    if !is_task_target(id) {
        return Some(t(
            "등록 경로는 역슬래시 하나로 시작해야 합니다",
            "a registration path must start with a single backslash",
        ));
    }
    if id.len() < 2 || id.len() > 260 {
        return Some(t(
            "등록 경로의 길이가 범위를 벗어납니다",
            "the registration path length is out of range",
        ));
    }
    if id.contains('/') {
        return Some(t(
            "등록 경로에 '/' 가 있습니다 — 스위치로 읽힐 수 있습니다",
            "the registration path contains '/' and could be read as a switch",
        ));
    }
    if id.contains('"') || id.contains('\0') || id.contains('%') {
        return Some(t(
            "등록 경로에 따옴표·NUL·환경변수 토큰이 있습니다",
            "the registration path contains a quote, NUL, or environment token",
        ));
    }
    if id.chars().any(|c| c.is_control()) {
        return Some(t(
            "등록 경로에 제어문자가 있습니다",
            "the registration path contains a control character",
        ));
    }
    let segs: Vec<&str> = id.trim_start_matches('\\').split('\\').collect();
    if segs.iter().any(|s| s.is_empty() || *s == "." || *s == "..") {
        return Some(t(
            "등록 경로에 빈 조각이나 '..' 가 있습니다",
            "the registration path has an empty segment or '..'",
        ));
    }
    // 후행 공백·점은 Windows 가 파일 이름에서 말없이 떼어 낸다. 그러면 우리가
    // 지목한 것과 실제로 열리는 것이 달라진다.
    if segs
        .iter()
        .any(|s| s.ends_with(' ') || s.ends_with('.') || s.starts_with(' '))
    {
        return Some(t(
            "등록 경로 조각의 앞뒤에 공백이나 점이 있습니다",
            "a registration path segment has a leading or trailing space or dot",
        ));
    }
    None
}

/// 상대 경로가 **루트 안에 머무는가.**
///
/// 목차는 컨테이너에서 온다. 컨테이너가 변조되면 `../../..` 하나로 임의 경로
/// 쓰기가 되고, 그것은 복원이 아니라 설치다 (불변식 R). 헤더 AAD 가 변조를
/// 잡지만 **탐지에만 기대지 않는다.**
pub fn rel_is_contained(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\\') || rel.contains(':') {
        return false;
    }
    rel.split('/')
        .all(|p| !p.is_empty() && p != "." && p != "..")
}

/// 길의 성분 하나를 `lstat` 한 답 — [`link_hit`] 이 받는다.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Node {
    /// 없다 — 그 아래는 복원이 새로 만든다.
    Missing,
    /// 링크가 아니다(폴더 · 파일 · 그 밖) — 그 소유자와 `st_mode`. 폴더이면 그 안의 root 링크를 믿을지를 이것으로
    /// 본다([`root_only`]).
    Plain { uid: u32, mode: u32 },
    /// 링크 — 그 링크 자체의 소유자와 가리키는 문자열(`readlink`).
    Link { uid: u32, to: std::path::PathBuf },
}

/// 링크를 따라가는 횟수의 상한 — 리눅스 커널의 `MAXSYMLINKS` 와 같다.
#[cfg(unix)]
const MAX_LINK_HOPS: usize = 40;

/// 이 폴더 안의 이름을 **root 만 바꿀 수 있는가**(이슈 #172) — root 의 것이고 group · other 가 쓸 수 없거나, root 의
/// sticky 폴더다(남이 가진 이름을 옮기거나 지우지 못한다). 이런 폴더에 놓인 root 링크만 믿는다 — 사용자가 쓸 수
/// 있는 폴더에는 다른 자리에 있던 root 의 링크를 rename 해 놓을 수 있다. 커널의 `fs.protected_symlinks` 와 같은
/// 생각이다. 남는 한계 — sticky 폴더에도 **새 이름**은 누구나 만들 수 있으므로, 사용자가 쓸 수 있는 다른 폴더에
/// root 의 링크가 있으면 그것을 sticky 폴더의 새 이름으로 옮겨 놓을 수는 있다.
#[cfg(unix)]
fn root_only(uid: u32, mode: u32) -> bool {
    only_root_and(0, uid, mode)
}

/// 이 폴더 안의 이름을 **root 와 `me` 만 바꿀 수 있는가**(이슈 #172) — 그 둘 가운데 하나의 것이고 group · other 가 쓸
/// 수 없거나 sticky 다. [`root_only`] 와 같은 생각이고, `me` 가 0 이면 그것과 같다. 꺼낼 폴더의 위 폴더가 이것을
/// 지나야 한다([`above_hit`]).
#[cfg(unix)]
fn only_root_and(me: u32, uid: u32, mode: u32) -> bool {
    const STICKY: u32 = 0o1000;
    (uid == 0 || uid == me) && (mode & GROUP_OTHER_WRITE == 0 || mode & STICKY != 0)
}

/// 꺼낼 폴더의 위 폴더 하나가 걸리는 까닭(이슈 #172) — **순수하다**. `folder` 는 링크를 푼 실제 경로, `uid` · `mode` 는
/// 그 자리의 `lstat`, `me` 는 지금 계정의 실효 uid 다. 그 안의 이름을 root 와 지금 계정만 바꿀 수 있어야 한다
/// ([`only_root_and`]). 꺼낼 폴더 자신([`extract_dir_hit`])과 달리 sticky 는 받는다 — 그 아래 성분도 root 나 지금
/// 계정의 것이라, sticky 인 위 폴더에서 남이 그 이름을 옮기거나 지우지 못한다. 남이 바꿀 수 있는 위 폴더에서는 그
/// 사람이 꺼내는 도중에 같은 부모 안의 이름 바꾸기로 꺼낼 폴더를 링크와 바꿔친다.
#[cfg(unix)]
pub(crate) fn above_hit(folder: &str, uid: u32, mode: u32, me: u32) -> Option<ExtractDirHit> {
    if only_root_and(me, uid, mode) {
        None
    } else if uid != 0 && uid != me {
        Some(ExtractDirHit::AboveSomeoneElses {
            folder: folder.to_string(),
            uid,
        })
    } else {
        Some(ExtractDirHit::AboveOthersCanWrite {
            folder: folder.to_string(),
            mode: mode & 0o7777,
        })
    }
}

/// group · other 의 쓰기 비트(`S_IWGRP | S_IWOTH`).
#[cfg(unix)]
const GROUP_OTHER_WRITE: u32 = 0o022;

/// 이미 있는 꺼낼 폴더가 걸리는 까닭(이슈 #172) — **순수하다**. `is_dir` · `uid` · `mode` 는 그 자리의 `lstat`, `me` 는
/// 지금 계정의 실효 uid 다. [`root_only`] 와 달리 sticky 도 받지 않는다 — sticky 폴더에도 새 이름은 누구나 만들므로
/// 남이 꺼낼 이름을 먼저 둘 수 있다(`/tmp` 바로 아래로 꺼내기).
#[cfg(unix)]
pub(crate) fn extract_dir_hit(is_dir: bool, uid: u32, mode: u32, me: u32) -> Option<ExtractDirHit> {
    if !is_dir {
        Some(ExtractDirHit::NotAFolder)
    } else if uid != me {
        Some(ExtractDirHit::NotMine { uid, me })
    } else if mode & GROUP_OTHER_WRITE != 0 {
        Some(ExtractDirHit::OthersCanWrite {
            mode: mode & 0o7777,
        })
    } else {
        None
    }
}

/// `place` 로 가는 길을 커널처럼 한 성분씩 걸으며 링크를 본다(이슈 #172 ①) — **순수하다**: `lstat` 은 부르는 쪽이
/// 준다. `place` 는 절대 경로다.
///
/// - 가운데 성분이 root 가 아닌 사용자의 링크면 걸린다([`LinkHit::NotRoot`]). root 의 링크는 그 링크가 놓인 폴더를
///   root 만 바꿀 수 있으면([`root_only`]) 따라가 그 너머의 성분도 보고, 아니면 걸린다([`LinkHit::LooseFolder`]).
///   너머를 보는 까닭 — root 가 단 `/srv/share` → `/home/alice/share` 너머에서 alice 가 링크를 달 수 있는데, 적힌
///   경로의 앞자리만 `lstat` 하면 그 링크는 커널이 말없이 따라가 보이지 않는다.
/// - 자리 자체가 링크면 `last` 가 정한다([`LastLink`]).
/// - 없는 성분에서 끝낸다 — 그 아래는 복원이 새로 만든다. 그 뒤에 `..` 가 남았으면 걸린다
///   ([`LinkHit::ClimbsPastMissing`]) — 쓰기의 `create_dir_all` 이 없는 폴더를 만든 뒤 그 `..` 로 걷지 않은 길에
///   올라가 거기의 링크를 따른다.
/// - `..` 는 링크를 따라간 뒤의 자리에서 한 칸 오른다.
#[cfg(unix)]
pub(crate) fn link_hit(
    place: &std::path::Path,
    last: LastLink,
    lstat: &mut dyn FnMut(&std::path::Path) -> std::io::Result<Node>,
) -> std::io::Result<Option<LinkHit>> {
    use std::path::PathBuf;
    let mut todo: std::collections::VecDeque<std::ffi::OsString> = link_parts(place).into();
    let mut at = PathBuf::from("/");
    let mut hops = 0;
    while let Some(part) = todo.pop_front() {
        if part == ".." {
            at.pop();
            continue;
        }
        let next = at.join(&part);
        let (uid, to) = match lstat(&next)? {
            Node::Missing => {
                let climbs = todo.iter().any(|p| p == "..");
                return Ok(climbs.then(|| LinkHit::ClimbsPastMissing {
                    missing: shown(&next),
                }));
            }
            Node::Plain { .. } => {
                at = next;
                continue;
            }
            Node::Link { uid, to } => (uid, to),
        };
        let refused_here = todo.is_empty() && last == LastLink::Refused;
        if let Some(hit) = link_problem(&next, uid, &to, &at, refused_here, lstat)? {
            return Ok(Some(hit));
        }
        hops += 1;
        if hops > MAX_LINK_HOPS {
            return Ok(Some(LinkHit::TooMany { link: shown(&next) }));
        }
        // 상대 링크는 그 링크가 있는 폴더(`at`)에서 푼다.
        if to.is_absolute() {
            at = PathBuf::from("/");
        }
        for p in link_parts(&to).into_iter().rev() {
            todo.push_front(p);
        }
    }
    Ok(None)
}

/// 걷다 만난 링크 `link`(폴더 `folder` 안 · 가리키는 문자열 `to`)를 따라가면 안 되는 까닭 — 따라가도 되면 `None`.
/// `refused_here` 는 그 링크가 되돌릴 자리 자체이고 그 자리가 [`LastLink::Refused`] 라는 뜻이다.
#[cfg(unix)]
fn link_problem(
    link: &std::path::Path,
    uid: u32,
    to: &std::path::Path,
    folder: &std::path::Path,
    refused_here: bool,
    lstat: &mut dyn FnMut(&std::path::Path) -> std::io::Result<Node>,
) -> std::io::Result<Option<LinkHit>> {
    let (link, to) = (shown(link), shown(to));
    if refused_here {
        return Ok(Some(LinkHit::Itself { link, to }));
    }
    if uid != 0 {
        return Ok(Some(LinkHit::NotRoot { link, uid, to }));
    }
    Ok(match lstat(folder)? {
        Node::Plain { uid, mode } if root_only(uid, mode) => None,
        _ => Some(LinkHit::LooseFolder { link, to }),
    })
}

#[cfg(unix)]
fn shown(p: &std::path::Path) -> String {
    p.to_string_lossy().to_string()
}

/// 걸을 성분 — 이름과 `..`. 뿌리 · `.` 는 뺀다.
#[cfg(unix)]
fn link_parts(p: &std::path::Path) -> Vec<std::ffi::OsString> {
    use std::path::Component;
    p.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_os_string()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        })
        .collect()
}

/// 실제 `lstat` — 링크면 그 링크 자체의 소유자와 가리키는 문자열이다. 없거나(`ENOENT`) 파일 아래를 물었으면
/// (`ENOTDIR`) 없는 것이다 — 그 아래에 쓰기는 스스로 실패한다.
#[cfg(unix)]
fn lstat_node(p: &std::path::Path) -> std::io::Result<Node> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(p) {
        Ok(md) if md.file_type().is_symlink() => Ok(Node::Link {
            uid: md.uid(),
            to: std::fs::read_link(p)?,
        }),
        Ok(md) => Ok(Node::Plain {
            uid: md.uid(),
            mode: md.mode(),
        }),
        Err(e) if is_missing(&e) => Ok(Node::Missing),
        Err(e) => Err(e),
    }
}

/// 없는 자리라는 답인가 — 없거나(`ENOENT`) 파일 아래를 물었다(`ENOTDIR`).
#[cfg(unix)]
fn is_missing(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

/// `at` 을, 없으면 가장 가까운 있는 위 폴더를 **푼 실제 경로**(이슈 #172 · 꺼낼 폴더의 위 폴더). 상대 경로는 지금
/// 폴더에서 푼다 — 쓰기도 그렇게 푼다.
#[cfg(unix)]
fn nearest_real(at: &str) -> std::io::Result<std::path::PathBuf> {
    let p = std::path::Path::new(at);
    let mut p = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()?.join(p)
    };
    loop {
        let e = match std::fs::canonicalize(&p) {
            Ok(real) => return Ok(real),
            Err(e) => e,
        };
        if !is_missing(&e) || !p.pop() {
            return Err(e);
        }
    }
}

/// 줄을 **종단 문자까지 그대로** 갈라 놓는다.
///
/// `lines()` 는 `\r\n` 과 `\n` 을 똑같이 버려서, 지우고 다시 이으면 파일 전체의
/// 줄 끝이 바뀐다. 설정 파일에서 그것은 우리가 손대지 않은 줄까지 바꾼 것이다.
fn split_keeping_endings(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let b = text.as_bytes();
    let mut start = 0usize;
    for (i, c) in b.iter().enumerate() {
        if *c == b'\n' {
            out.push(&text[start..=i]);
            start = i + 1;
        }
    }
    if start < text.len() {
        out.push(&text[start..]);
    }
    out
}

/// 그 번호의 줄 내용. 줄 끝과 양끝 공백은 뺀다 — 수집기가 담는 것이 그것이다.
pub fn nth_line(text: &str, line_no: u32) -> Option<String> {
    let idx = (line_no as usize).checked_sub(1)?;
    split_keeping_endings(text)
        .get(idx)
        // **줄 끝만 뗀다. 들여쓰기는 남긴다** (2026-10-27 · C-4 측정).
        //
        // 이 값은 격리 컨테이너에 담겨 복원에 그대로 쓰인다
        // (`remedy-apply` 의 `EntryKind::TextLine` 가지 — 그 주석이 *"줄을
        // 그대로 들고 있다"* 고 적은 자리다). 양끝을 다듬으면 **되돌린 줄이
        // 원본과 다른 바이트**가 된다. 설정 파일에서는 모양만 어긋나지만,
        // C-5 가 소스 파일을 이 Op 의 사거리에 넣은 뒤로는 되돌린 `.php` 가
        // 원본과 달라진다 — 실측에서 그렇게 나왔다.
        //
        // 줄 끝을 떼는 것은 남긴다: [`insert_text_line`] 이 **파일이 쓰는 줄
        // 끝을 붙이므로** 여기서 들고 있으면 두 번 들어간다.
        //
        // **대조는 이 값이 아니라 계획의 값으로 한다.** `remove_text_line` 은
        // 양쪽을 다듬어 견주므로(수집기가 담는 것이 다듬은 줄이다) 이 변화가
        // 룰이 보는 `text_config.line` 이나 그 대조를 건드리지 않는다.
        .map(|l| l.trim_end_matches(['\r', '\n']).to_string())
}

/// 텍스트에서 줄 하나를 뺀 결과. 번호나 내용이 어긋나면 `None`.
///
/// 비교는 **양끝 공백과 줄 끝을 뺀 내용**으로 한다. 수집기가 담는 것이 그것이고,
/// 편집기가 줄 끝 공백을 건드리는 일은 흔하다.
pub fn remove_text_line(text: &str, line_no: u32, expect: &str) -> Option<String> {
    let lines = split_keeping_endings(text);
    let idx = (line_no as usize).checked_sub(1)?;
    let got = lines.get(idx)?;
    if !same_text_line(got, expect) {
        return None;
    }
    let mut out = String::with_capacity(text.len() - got.len());
    for (i, l) in lines.iter().enumerate() {
        if i != idx {
            out.push_str(l);
        }
    }
    Some(out)
}

/// 그 줄이 그 내용인가 — 줄 끝과 양끝 공백을 떼고 견준다. 지우기([`remove_text_line`])와 복원의 *"이미 돌아와
/// 있는가"*(`FsRestore` 의 `text_line_restore`)가 같은 대조를 쓴다 — 둘이 갈라지면 지운 줄을 복원이 못 알아보거나
/// 그 반대가 된다.
fn same_text_line(got: &str, want: &str) -> bool {
    got.trim_end_matches(['\r', '\n']).trim() == want.trim()
}

/// 뺐던 줄을 그 자리에 되돌린다.
///
/// 파일이 그만큼 길지 않으면 **끝에 붙인다.** 복원 시점의 파일이 백업 시점과
/// 다를 수 있고, 그때 없는 자리에 억지로 넣는 것보다 끝에 두는 편이 낫다 —
/// 줄이 사라지는 것보다는 자리가 다른 편이 낫기 때문이다.
pub fn insert_text_line(text: &str, line_no: u32, line: &str) -> String {
    let lines = split_keeping_endings(text);
    // 파일이 쓰는 줄 끝을 따른다. 하나도 없으면 `\n`.
    let ending = if lines.iter().any(|l| l.ends_with("\r\n")) {
        "\r\n"
    } else {
        "\n"
    };
    let idx = (line_no as usize).saturating_sub(1).min(lines.len());
    let mut out = String::with_capacity(text.len() + line.len() + 2);
    for l in lines.iter().take(idx) {
        out.push_str(l);
    }
    // 앞 줄이 줄 끝 없이 끝났다면(파일 마지막 줄) 먼저 끊어 준다.
    if !out.is_empty() && !out.ends_with('\n') {
        out.push_str(ending);
    }
    out.push_str(line.trim_end_matches(['\r', '\n']));
    out.push_str(ending);
    for l in lines.iter().skip(idx) {
        out.push_str(l);
    }
    out
}

/// 점으로 이은 키 경로를 따라간다. 배열은 숫자 조각이다 (수집기의 `flatten` 과
/// 같은 규약).
fn json_walk<'a>(
    v: &'a mut serde_json::Value,
    parts: &[&str],
) -> Option<&'a mut serde_json::Value> {
    let mut cur = v;
    for p in parts {
        cur = match cur {
            serde_json::Value::Object(m) => m.get_mut(*p)?,
            serde_json::Value::Array(a) => a.get_mut(p.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

/// JSON 에서 키 하나를 지운 텍스트. 없으면 `None`.
///
/// **파싱해서 다시 쓴다.** 들여쓰기와 키 순서가 바뀌므로 백업은 값이 아니라
/// **파일 원본 전체**다 (설계-02 §9). 그래야 복원이 바이트로 정확하다.
pub fn json_remove_key(text: &str, key_path: &str) -> Option<String> {
    let mut v: serde_json::Value = serde_json::from_str(text).ok()?;
    let parts: Vec<&str> = key_path.split('.').collect();
    let (last, parents) = parts.split_last()?;
    let holder = json_walk(&mut v, parents)?;
    match holder {
        serde_json::Value::Object(m) => m.remove(*last).map(|_| ())?,
        // 배열에서 원소를 빼면 **뒤 원소의 색인이 전부 밀린다.** 같은 파일의
        // 다른 Action 이 그 색인을 가리키고 있으면 엉뚱한 것을 지운다.
        serde_json::Value::Array(_) => return None,
        _ => return None,
    }
    serde_json::to_string_pretty(&v).ok()
}

/// JSON 의 키에 문자열 값을 쓴다. 그 자리가 없으면 `None` — **만들지 않는다.**
pub fn json_set_key(text: &str, key_path: &str, value: &str) -> Option<String> {
    let mut v: serde_json::Value = serde_json::from_str(text).ok()?;
    let parts: Vec<&str> = key_path.split('.').collect();
    let slot = json_walk(&mut v, &parts)?;
    *slot = serde_json::Value::String(value.to_string());
    serde_json::to_string_pretty(&v).ok()
}

/// `.lnk` 에서 인자를 뺀 바이트. 인자가 없으면 `None` (할 일이 없다).
///
/// # 왜 순수 함수인가
///
/// 이 변환이 틀리면 바로가기가 통째로 깨진다. 파일을 만들지 않고 잴 수 있어야
/// 실패 사례를 시험으로 남길 수 있다.
///
/// # 구조
///
/// 헤더(0x4C) 뒤에 IDList·LinkInfo 가 선택적으로 오고, 그 뒤 **StringData 가
/// 고정 순서**로 온다 (NAME · RELATIVE_PATH · WORKING_DIR · ARGUMENTS ·
/// ICON_LOCATION). 하나를 건너뛰면 그 뒤가 전부 밀리므로 순서대로 걸어가
/// 인자 항목의 시작과 끝을 찾고, 그 구간을 들어낸 뒤 플래그 비트를 끈다.
/// `.desktop` 의 `Exec=` 를 실행 파일과 인자로 가른다.
///
/// # 필드 코드를 인자로 세지 않는다
///
/// XDG 는 `%f`·`%U`·`%i` 같은 자리표시자를 정의한다 — 실행할 때 파일 이름 등으로
/// 치환되는 것이지 **실제 인자가 아니다.** 담아 두면 룰이 `args contains "%"` 로
/// 잡히고, 인자를 지우는 Op 이 그것까지 지운다.
///
/// # 왜 쓰기 경계에 있는가
///
/// 한동안 이 규칙이 **수집기와 쓰기 백엔드 두 곳에** 따로 적혀 있었다. 수집기가
/// "인자" 라고 담은 것과 실행기가 "인자" 라고 떼는 것이 갈라지면, 계획이 본
/// 것과 실행이 하는 것이 조용히 달라진다 — 그리고 2026-09-06 에 계획이 그
/// 값을 담기 시작하면서 그 둘이 **같아야만 하는 값**이 됐다.
pub fn split_exec(exec: &str) -> (String, String) {
    let mut it = exec.split_whitespace();
    let cmd = it.next().unwrap_or("").to_string();
    let args: Vec<&str> = it
        .filter(|a| !(a.len() == 2 && a.starts_with('%')))
        .collect();
    (cmd, args.join(" "))
}

/// `.desktop` 본문에서 `[Desktop Entry]` 의 `Exec=` 인자만 뽑는다.
///
/// `[Desktop Action Foo]` 의 `Exec=` 는 그 동작의 것이지 항목의 것이 아니다 —
/// 수집기와 같은 판단이다.
pub fn desktop_exec_args(text: &str) -> Option<String> {
    let mut in_entry = false;
    for raw in text.lines() {
        let line = raw.trim_start();
        if line.starts_with('[') && line.ends_with(']') {
            in_entry = line.eq_ignore_ascii_case("[Desktop Entry]");
        } else if in_entry {
            if let Some(v) = line.strip_prefix("Exec=") {
                return Some(split_exec(v).1);
            }
        }
    }
    None
}

/// 계획이 본 인자와 지금 파일의 인자가 **같은가**.
///
/// 수집기는 유니코드 정규화(NFC)를 거쳐 담고 파일은 날것이다. 그 차이로
/// 거절하면 정상 치료가 막히므로 양쪽을 같은 모양으로 맞춰 견준다. 앞뒤 공백도
/// 뗀다 — `Exec=` 를 다시 지을 때 생기는 차이지 인자의 차이가 아니다.
pub fn same_args(a: &str, b: &str) -> bool {
    remedy_sdk::normalize::nfc(a.trim()) == remedy_sdk::normalize::nfc(b.trim())
}

/// `.lnk` 의 인자 구간 `[시작, 끝)` 과 유니코드 여부.
///
/// 읽는 쪽과 지우는 쪽이 **같은 계산**을 봐야 한다. 따로 적으면 한쪽만 고쳤을
/// 때 "본 것과 지운 것이 다른" 상태가 조용히 생긴다.
fn lnk_args_span(b: &[u8]) -> Option<(usize, usize, bool)> {
    const HEADER_SIZE: usize = 0x4C;
    const HAS_LINK_TARGET_ID_LIST: u32 = 1;
    const HAS_LINK_INFO: u32 = 1 << 1;
    const HAS_NAME: u32 = 1 << 2;
    const HAS_RELATIVE_PATH: u32 = 1 << 3;
    const HAS_WORKING_DIR: u32 = 1 << 4;
    const HAS_ARGUMENTS: u32 = 1 << 5;
    const IS_UNICODE: u32 = 1 << 7;

    let u16_at = |o: usize| -> Option<usize> {
        Some(u16::from_le_bytes([*b.get(o)?, *b.get(o + 1)?]) as usize)
    };
    let u32_at = |o: usize| -> Option<u32> {
        Some(u32::from_le_bytes([
            *b.get(o)?,
            *b.get(o + 1)?,
            *b.get(o + 2)?,
            *b.get(o + 3)?,
        ]))
    };

    if u32_at(0)? as usize != HEADER_SIZE {
        return None;
    }
    let flags = u32_at(20)?;
    if flags & HAS_ARGUMENTS == 0 {
        return None;
    }
    let unicode = flags & IS_UNICODE != 0;
    let mut off = HEADER_SIZE;

    if flags & HAS_LINK_TARGET_ID_LIST != 0 {
        off = off.checked_add(2)?.checked_add(u16_at(off)?)?;
    }
    if flags & HAS_LINK_INFO != 0 {
        off = off.checked_add(u32_at(off)? as usize)?;
    }
    // 문자 수 * (유니코드면 2) + 길이 필드 2바이트.
    let skip = |o: usize| -> Option<usize> {
        let n = u16::from_le_bytes([*b.get(o)?, *b.get(o + 1)?]) as usize;
        o.checked_add(2)?
            .checked_add(if unicode { n * 2 } else { n })
    };
    for f in [HAS_NAME, HAS_RELATIVE_PATH, HAS_WORKING_DIR] {
        if flags & f != 0 {
            off = skip(off)?;
        }
    }
    let start = off;
    let end = skip(off)?;
    if end > b.len() {
        return None;
    }
    Some((start, end, unicode))
}

/// `.lnk` 이 담고 있는 인자 문자열. 인자 항목이 없으면 `None`.
pub fn shortcut_arguments(b: &[u8]) -> Option<String> {
    let (start, end, unicode) = lnk_args_span(b)?;
    let body = b.get(start + 2..end)?;
    if unicode {
        let u: Vec<u16> = body
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&u))
    } else {
        Some(String::from_utf8_lossy(body).into_owned())
    }
}

pub fn strip_shortcut_arguments(b: &[u8]) -> Option<Vec<u8>> {
    const HAS_ARGUMENTS: u32 = 1 << 5;
    let (start, end, _) = lnk_args_span(b)?;

    let mut out = Vec::with_capacity(b.len() - (end - start));
    out.extend_from_slice(&b[..start]);
    out.extend_from_slice(&b[end..]);
    // **플래그를 끄지 않으면 그 뒤 항목이 인자로 읽힌다.** 아이콘 경로가
    // 명령행 인자가 되는 셈이라, 구간만 들어내는 것으로는 부족하다.
    let flags = u32::from_le_bytes([b[20], b[21], b[22], b[23]]);
    let cleared = (flags & !HAS_ARGUMENTS).to_le_bytes();
    out[20..24].copy_from_slice(&cleared);
    Some(out)
}

/// 보안 제품 예외 항목 하나.
///
/// **인코딩은 상위가 정한다.** 이 크레이트는 데이터를 내놓을 뿐이며, 컨테이너에
/// 무슨 형식으로 담을지는 `remedy-apply` 의 몫이다 — `FileMeta` 와 같은 층 나눔이다.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AvExclusion {
    /// `path` · `process` · `ext`.
    pub kind: String,
    /// 제외 대상. Windows 에서는 레지스트리 **값 이름**이다.
    pub value: String,
}

/// 보안 제품 예외 목록이 사는 자리. 백업의 `origin` 이 이것이다.
///
/// 파일 경로도 레지스트리 값도 아니라 복원의 "완전히 지정된 대상" 검사에 걸린다.
/// 목록 전체가 대상이므로 그것이 맞다 — 되돌릴 자리는 코어가 안다.
pub const AV_EXCLUSIONS_ORIGIN: &str = "av_exclusions";

/// Defender 제외 목록이 사는 키. 값 **이름**이 제외 대상이고 값은 표식(0)이다.
///
/// **수집기와 쓰기 백엔드가 같은 상수를 본다.** 한동안 두 곳에 따로 적혀 있었다 —
/// 같은 사실을 두 곳에 적으면 반드시 갈라진다.
pub const DEFENDER_EXCLUSION_ROOT: &str = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions";

/// `(kind, 하위 키)`. `kind` 는 `AvExclusion::kind` 와 증거 레코드가 쓰는 값이다.
pub const DEFENDER_EXCLUSIONS: [(&str, &str); 3] = [
    ("path", "Paths"),
    ("process", "Processes"),
    ("ext", "Extensions"),
];

/// 예외 항목 하나를 가리키는 Action 대상을 `(kind, 값)` 으로 가른다.
///
/// # 왜 `split_value_name` 을 쓸 수 없는가
///
/// **제외 항목의 값 이름 자체가 경로다.** `...\Exclusions\Paths\C:\Users\x\y`
/// 를 마지막 역슬래시에서 자르면 키가 `...\Paths\C:\Users\x` 가 되고, 그런
/// 키는 없다. 없는 키를 열려다 실패하면 실행기는 그것을 *"크래시 뒤 이미 지워진
/// 것"* 으로 보아 **조용히 성공으로 넘긴다** — 악성 코드가 등록한 예외가 그대로
/// 남는데 `apply` 는 완전 치료(1)로 끝났다 (2026-08-31 실기기 실측).
///
/// 그래서 경계는 마지막 역슬래시가 아니라 **아는 접두사 셋**이다.
///
/// 대상 문자열은 계획기가 `<source 키>\<값 이름>` 으로 만든다
/// (`remedy-plan` 의 `target_of`). 대소문자는 무시한다 — 레지스트리 경로가
/// 그렇고, 접두사를 못 알아보면 Action 이 거부된다.
pub fn split_av_exclusion(target: &str) -> Option<(&'static str, &str)> {
    for (kind, leaf) in DEFENDER_EXCLUSIONS {
        let prefix = format!("{DEFENDER_EXCLUSION_ROOT}\\{leaf}\\");
        // **바이트 색인으로 자르지 않는다.** 접두사가 ASCII 여도 대상은 아무
        // 문자열이나 올 수 있고, 그 바이트 위치가 문자 경계가 아니면 슬라이스가
        // 패닉한다. `get` 은 경계가 아니면 `None` 을 준다.
        let Some(head) = target.get(..prefix.len()) else {
            continue;
        };
        if !head.eq_ignore_ascii_case(&prefix) {
            continue;
        }
        let value = &target[prefix.len()..];
        // 값이 비면 항목이 아니라 **키 그 자체다.**
        if value.is_empty() {
            continue;
        }
        return Some((kind, value));
    }
    None
}

/// `<하이브>\<키>\<값 이름>` 을 키와 값 이름으로 가른다.
///
/// **마지막 역슬래시가 경계다.** 역슬래시로 끝나면 값 이름이 빈 문자열이고,
/// 그것은 오류가 아니라 **(기본) 값**이다 — `exefile\shell\open\command` 의
/// 기본값처럼 하이재킹의 주요 표적이 거기 있다.
pub fn split_value_name(target: &str) -> Option<(&str, &str)> {
    let at = target.rfind('\\')?;
    Some((&target[..at], &target[at + 1..]))
}

/// 설정 파일을 텍스트로 읽는다.
///
/// UTF-8 이 아니면 손실 변환한다. 설정 파일은 대개 UTF-8 이고, 아니어도 **읽지
/// 못해 아무것도 못 하는 것보다 낫다** — 다만 비 UTF-8 바이트가 있는 줄은 내용
/// 대조에서 어긋나 그 Action 이 실패하고, 그것이 안전한 실패다.
fn read_text(path: &str) -> Result<String, PlatformError> {
    let bytes = std::fs::read(path).map_err(|e| PlatformError::io(path, e))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// 이식 가능한 파일 복원. 플랫폼 백엔드가 이것을 쓴다.
///
/// 여기 있는 것은 **어느 OS 에서나 같게 동작하는 부분**뿐이다 — 본문, 수정 시각,
/// 읽기 전용 비트. SDDL·소유자·mode·xattr 처럼 OS 고유인 것은 `meta` 가 덧붙이며,
/// 아직 없는 것은 조용히 넘기지 않고 `lost` 에 적는다.
pub struct FsRestore;

/// 이 플랫폼에서 쓸 수 없는 메타데이터를 보고서에 적는다.
///
/// **가진 정보를 못 쓴다는 사실을 말하지 않으면 사용자는 복원이 완전했다고 믿는다.**
/// Windows 스냅샷을 리눅스에서 되돌리는 경로는 지원 범위 밖이지만(설계-02 §9),
/// 그렇더라도 무엇이 빠졌는지는 말해야 한다.
fn note_cross_platform(meta: &FileMeta, report: &mut RestoreReport) {
    if meta.sddl.is_some() && !cfg!(windows) {
        report.lose(
            "sddl",
            remedy_sdk::i18n::t(
                "이 플랫폼에는 Windows 보안 디스크립터가 없습니다",
                "this platform has no Windows security descriptors",
            ),
        );
    }
    if meta.owner().is_some() && !cfg!(unix) {
        report.lose(
            "owner",
            remedy_sdk::i18n::t(
                "이 플랫폼에는 POSIX 소유자가 없습니다",
                "this platform has no POSIX owners",
            ),
        );
    }
    if meta.mode.is_some() && !cfg!(unix) {
        report.lose(
            "mode",
            remedy_sdk::i18n::t(
                "이 플랫폼에는 POSIX 권한 비트가 없습니다",
                "this platform has no POSIX permission bits",
            ),
        );
    }
    if !meta.xattrs.is_empty() && !cfg!(unix) {
        report.lose(
            "xattr",
            remedy_sdk::i18n::t(
                "이 플랫폼에는 확장 속성이 없습니다",
                "this platform has no extended attributes",
            ),
        );
    }
}

/// 계획의 소유자 · mode 칸(Unix) — 되돌리는 차례(`meta::restore_platform`)와 같게 소유자를 먼저 적는다.
///
/// 소유자 칸이 없는 Unix 격리물(1.26.0 까지 — mode 는 있고 uid 가 없다)은 소유자를 모른다고 **복원 전에** 적고,
/// setuid · setgid 가 있으면 그것을 빼고 되돌린다고 적는다(이슈 #172 ①). mode 도 없는 것(다른 OS 에서 담은 것 ·
/// 지속성 색인)은 소유자를 말하지 않는다 — 다른 OS 의 것은 `note_cross_platform` 이 말하고, 지속성 유닛의 소유자는
/// 색인(`PersistenceIndex::owner`)이 따로 든다. 꺼내기도 소유자를 비워(`FileMeta::for_extract`) 이 갈래로 온다 —
/// 그때의 소유자 줄은 `remedy-core` 의 꺼내기가 뺀다.
fn plan_owner_and_mode(meta: &FileMeta, r: &mut RestoreReport) {
    let known = meta.owner().is_some();
    if known {
        r.restored.push("owner".into());
    } else if meta.mode.is_some() {
        r.lose(
            "owner",
            remedy_sdk::i18n::t(
                "격리할 때 소유자를 담지 않았습니다",
                "the owner was not captured at quarantine",
            ),
        );
    }
    match meta.mode {
        Some(m) if !known && m & SETID_BITS != 0 => r.lose(
            "mode",
            remedy_sdk::i18n::t(
                "소유자를 모르므로 setuid · setgid 비트는 빼고 되돌립니다",
                "the owner is unknown, so the setuid and setgid bits are left off",
            ),
        ),
        Some(_) => r.restored.push("mode".into()),
        None => {}
    }
}

/// 이름으로 쓰고 이름으로 메타데이터를 되돌린다 — Windows(와 Unix 가 아닌 플랫폼)의 복원 쓰기. Unix 는
/// `open_place` · `write_opened` 다.
#[cfg(not(unix))]
fn write_by_name(
    path: &std::path::Path,
    dest: &str,
    content: &[u8],
    meta: &FileMeta,
    report: &mut RestoreReport,
) -> Result<(), PlatformError> {
    // 읽기 전용이던 파일이 그 자리에 남아 있으면 쓰기가 막힌다. **권한을 푸는
    // 대신 지운다** — `set_readonly(false)` 는 Unix 에서 0o666 이 되어 원래보다
    // 넓은 권한을 준다. 어차피 내용을 통째로 덮어쓰므로 지우고 새로 만드는
    // 편이 의미도 맞다.
    if let Ok(md) = std::fs::metadata(path) {
        if md.permissions().readonly() {
            std::fs::remove_file(path).map_err(|e| PlatformError::io(dest, e))?;
        }
    }

    std::fs::write(path, content).map_err(|e| PlatformError::io(dest, e))?;
    report.restored.push("content".into());

    if let Some(secs) = meta.mtime_unix {
        let nanos = meta.mtime_nanos.unwrap_or(0);
        match system_time(secs, nanos) {
            Some(t) => {
                let f = std::fs::File::options()
                    .write(true)
                    .open(path)
                    .map_err(|e| PlatformError::io(dest, e))?;
                match f.set_modified(t) {
                    Ok(()) => report.restored.push("mtime".into()),
                    Err(e) => report.lose("mtime", e.to_string()),
                }
            }
            None => report.lose(
                "mtime",
                remedy_sdk::i18n::t(
                    "표현할 수 없는 시각입니다",
                    "the timestamp cannot be represented",
                ),
            ),
        }
    }

    // **생성 시각은 Windows 에서만 되돌린다.**
    //
    // 격리로 지운 파일을 되살리면 그 자리에 *새* 파일이 생기고, 생성 시각은
    // 되살린 순간이 된다. 그것을 고치지 않으면 감염 전후 지문 대조(G2)가
    // 어긋나고, 파일이 언제 만들어졌는지를 근거로 삼는 분석도 어긋난다.
    //
    // NTFS 의 파일 터널링(같은 이름·같은 디렉터리로 15초 안에 다시 만들면
    // 생성 시각을 물려준다)이 짧은 왕복을 가려 준 적이 있다 — **그 초록은
    // 복원 능력이 아니라 타이밍이었다** (2026-08-28 v1 점검).
    #[cfg(windows)]
    if let Some(secs) = meta.btime_unix {
        use std::os::windows::fs::FileTimesExt;
        let nanos = meta.btime_nanos.unwrap_or(0);
        match system_time(secs, nanos) {
            Some(t) => {
                let f = std::fs::File::options()
                    .write(true)
                    .open(path)
                    .map_err(|e| PlatformError::io(dest, e))?;
                let times = std::fs::FileTimes::new().set_created(t);
                match f.set_times(times) {
                    Ok(()) => report.restored.push("btime".into()),
                    Err(e) => report.lose("btime", e.to_string()),
                }
            }
            None => report.lose(
                "btime",
                remedy_sdk::i18n::t(
                    "표현할 수 없는 시각입니다",
                    "the timestamp cannot be represented",
                ),
            ),
        }
    }
    #[cfg(not(windows))]
    report.lose(
        "btime",
        remedy_sdk::i18n::t(
            "이 운영체제에서는 이 값을 바꿀 수 없습니다",
            "this operating system cannot set this value",
        ),
    );

    // 읽기 전용은 **마지막에** 건다. 먼저 걸면 그 뒤의 쓰기가 막힌다.
    //
    // 푸는 쪽은 부르지 않는다. 방금 만든 파일은 이미 쓰기 가능하고,
    // `set_readonly(false)` 를 부르면 Unix 에서 0o666 이 되어 원래보다 넓어진다.
    if let Some(ro) = meta.readonly {
        if ro {
            let md = std::fs::metadata(path).map_err(|e| PlatformError::io(dest, e))?;
            let mut p = md.permissions();
            p.set_readonly(true);
            match std::fs::set_permissions(path, p) {
                Ok(()) => report.restored.push("readonly".into()),
                Err(e) => report.lose("readonly", e.to_string()),
            }
        } else {
            report.restored.push("readonly".into());
        }
    }

    // OS 고유 메타데이터는 **읽기 전용 다음에** 되돌린다. Unix 에서 `mode` 와
    // `readonly` 는 같은 비트를 건드리는데, 둘 다 있으면 더 구체적인 `mode` 가
    // 이겨야 한다. Windows 에서는 읽기 전용이 속성이고 DACL 쓰기는
    // WRITE_DAC 권한이라 서로 막지 않는다.
    crate::meta::restore_from(dest, meta, report);
    Ok(())
}

/// 되돌릴 자리(마지막 성분)를 **한 번 연다**(Unix · 이슈 #172) — 그 뒤의 본문 · 수정 시각 · 읽기 전용 · 소유자 ·
/// mode · 확장 속성은 모두 이 파일 하나로 한다([`write_opened`]). 같은 이름으로 다시 풀지 않으므로, 연 뒤 그 이름을
/// 링크로 바꿔도 링크 너머에 가지 않는다. 꺼내기도 이 길을 지난다 — 꺼낼 자리에 미리 둔 링크 · 하드 링크를 따라
/// 쓰지 않는다.
///
/// - `O_NOFOLLOW` — 자리가 링크면 `ELOOP` 로 열리지 않는다. 따라가지 않고 그 항목은 실패다.
/// - `O_NONBLOCK` — 자리가 이름 붙은 파이프면 읽는 쪽을 기다리지 않는다. 기다리면 복원이 멈추고, 읽는 쪽이
///   나타나면 담아 둔 본문을 그 사람에게 흘린다. 일반 파일에도 뜻이 하나 있다 — 다른 프로세스의 리스(lease)나 NFS
///   위임이 걸린 파일은 기다리지 않고 `EWOULDBLOCK` 으로 열리지 않는다. 그때는 같은 플래그로 짧게 쉬며 다시 연다
///   ([`waiting_out_a_lease`] — 1.26.0 의 쓰기는 리스가 풀릴 때까지 기다렸다).
/// - 연 뒤 `fstat` 으로 일반 파일이고 이름이 하나(`nlink == 1`)인지 본다 — 하드 링크면 그 inode 는 다른 자리의
///   파일이기도 하다. 아니면 비우기 전에 실패한다. 그래서 `O_TRUNC` 로 열지 않고 본 뒤에 비운다.
/// - 새 파일은 담아 둔 mode 가 있으면 0600 으로 만든다 — 본문을 쓰는 동안 남이 열어 두지 못하고, 끝에 그 mode 로
///   바꾼다. 없으면 앞과 같은 0666(umask 를 뺀다)이다.
/// - 읽기 전용 파일이 그 자리에 있으면 앞과 같이 지우고 새로 만든다. 링크인지는 `lstat` 으로 본다 — 링크는 지우지
///   않고 열기에서 실패한다. 이름을 지우는 것은 하드 링크의 다른 이름에 닿지 않는다.
///
/// 남는 것은 **가운데 성분**의 바꿔치기다 — 부모 폴더는 이름으로 풀므로, 링크 가드의 물음과 이 열기 사이에 가운데
/// 성분을 링크로 바꾸면 그 너머에서 연다. 성분마다 `openat(O_NOFOLLOW)` 로 걷는 길은 std 에 없다.
#[cfg(unix)]
fn open_place(dest: &str, meta: &FileMeta) -> Result<std::fs::File, PlatformError> {
    let path = std::path::Path::new(dest);
    if let Ok(md) = std::fs::symlink_metadata(path) {
        if md.file_type().is_file() && md.permissions().readonly() {
            std::fs::remove_file(path).map_err(|e| PlatformError::io(dest, e))?;
        }
    }
    open_nofollow(dest, if meta.mode.is_some() { 0o600 } else { 0o666 })
}

/// 자리 자체의 **믿는 root 링크만 따라가** 그 끝을 [`open_nofollow`] 로 한 번 연다(리눅스 · 이슈 #172) — 유닛 파일
/// 쓰기다([`LastLink::Followed`] 로 묻는 통째 쓰기). `systemctl link` 로 단 유닛은 유닛 자리가 root 의 링크라 그
/// 너머에 써야 되돌아온다. 마지막 성분이 링크면 root 의 것이고 놓인 폴더를 root 만 바꿀 수 있을 때([`root_only`] ·
/// 링크 가드와 같은 규칙)만 따라가고, 그 밖의 링크는 따라가지 않고 실패한다. 믿는 링크는 놓인 폴더를 root 만 바꾸므로
/// 물은 뒤에 바뀌지 않고, 링크가 끝난 자리는 `O_NOFOLLOW` 로 열므로 물음과 열기 사이에 그 자리를 링크 · 하드 링크로
/// 바꿔도 따라가지 않는다. 남는 것은 [`open_place`] 와 같이 가운데 성분이다. 읽기 전용 파일을 지우고 새로 만들지
/// 않는다 — 앞의 `std::fs::write` 와 같이 그 파일에 쓴다.
#[cfg(target_os = "linux")]
pub(crate) fn open_through_root_links(dest: &str) -> Result<std::fs::File, PlatformError> {
    use std::os::unix::fs::MetadataExt;
    let mut at = std::path::PathBuf::from(dest);
    for _ in 0..=MAX_LINK_HOPS {
        let Ok(Node::Link { uid, to }) = lstat_node(&at) else {
            return open_nofollow(&shown(&at), 0o666);
        };
        let folder = at.parent().map_or_else(
            || std::path::PathBuf::from("/"),
            std::path::Path::to_path_buf,
        );
        let trusted =
            uid == 0 && std::fs::metadata(&folder).is_ok_and(|m| root_only(m.uid(), m.mode()));
        if !trusted {
            return Err(PlatformError::refused(
                "쓸 자리가 믿을 수 없는 링크입니다(root 의 것이 아니거나 root 가 아닌 사용자도 바꿀 수 있는 폴더에 있습니다) — 링크를 따라 쓰지 않았습니다".into(),
                "the place to write is a link that is not trusted (not root's, or in a folder users other than root can change) — nothing was written through it".into(),
            ));
        }
        at = folder.join(to);
    }
    Err(PlatformError::refused(
        "쓸 자리의 링크가 너무 많이 이어집니다 — 쓰지 않았습니다".into(),
        "too many links at the place to write — it was not written".into(),
    ))
}

/// 마지막 성분을 **따라가지 않고** 한 번 연다 — `O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK`. 일반 파일이고 이름이
/// 하나(`nlink == 1`)인지 본 뒤에 비운다 — 까닭은 [`open_place`] 에 적었다. 새 파일은 `create_mode`(umask 를 뺀다)로
/// 만든다.
#[cfg(unix)]
fn open_nofollow(dest: &str, create_mode: u32) -> Result<std::fs::File, PlatformError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let io = |e| PlatformError::io(dest, e);
    let f = waiting_out_a_lease(
        || {
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .mode(create_mode)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(dest)
        },
        LEASE_WAIT,
    )
    .map_err(|e| link_refused(dest, e))?;
    let md = f.metadata().map_err(io)?;
    if !md.file_type().is_file() {
        return Err(PlatformError::refused(
            "쓸 자리가 일반 파일이 아닙니다 — 그 자리에 쓰지 않았습니다".into(),
            "the place to write is not a regular file — it was not written".into(),
        ));
    }
    if md.nlink() != 1 {
        let n = md.nlink();
        return Err(PlatformError::refused(
            format!("쓸 자리의 파일에 다른 이름이 걸려 있습니다(하드 링크 · 링크 수 {n}) — 그 파일에 쓰지 않았습니다"),
            format!("the file at the place to write has other names (hard link · link count {n}) — it was not written"),
        ));
    }
    f.set_len(0).map_err(io)?;
    Ok(f)
}

/// 리스(lease) · NFS 위임이 걸린 파일의 열기를 다시 해 보는 시간의 상한([`waiting_out_a_lease`]) — 커널 기본
/// `lease-break-time`(45초)에 여유를 둔다. 리스를 쥔 쪽이 그 안에 놓지 않으면 커널이 스스로 풀므로, 기본값의 기계에서는
/// 1.26.0 의 쓰기(풀릴 때까지 기다렸다)와 같이 끝에는 열린다.
#[cfg(unix)]
const LEASE_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// 위 다시 열기 사이에 한 번 쉬는 길이.
#[cfg(unix)]
const LEASE_RETRY_PAUSE: std::time::Duration = std::time::Duration::from_millis(20);

/// `open` 이 `EWOULDBLOCK`(`EAGAIN`)이면 짧게 쉬며 같은 열기를 다시 한다 — `wait` 가 지나면 그 오류 그대로다. 다른
/// 오류는 다시 하지 않는다.
///
/// 쓰기는 `O_NONBLOCK` 으로 연다([`open_place`]). 다른 프로세스의 리스나 NFS 위임이 걸린 파일을 그 플래그로 열면 커널이
/// 리스 풀기만 걸고 기다리지 않은 채 `EWOULDBLOCK` 을 돌려준다(`fcntl(2)` 의 Leases). 플래그를 빼고 다시 열지 않는다 —
/// 그 사이 자리가 이름 붙은 파이프로 바뀌면 그 열기가 멈춘다.
#[cfg(unix)]
fn waiting_out_a_lease<T>(
    mut open: impl FnMut() -> std::io::Result<T>,
    wait: std::time::Duration,
) -> std::io::Result<T> {
    let started = std::time::Instant::now();
    loop {
        match open() {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && started.elapsed() < wait => {
                std::thread::sleep(LEASE_RETRY_PAUSE);
            }
            got => return got,
        }
    }
}

/// 열기가 링크에서 멈췄으면(`O_NOFOLLOW` 의 `ELOOP`) 그 사유 한 줄 — 그 밖의 실패는 OS 가 준 그대로다. 경로
/// 가운데의 링크가 너무 많이 이어져도 `ELOOP` 이므로 자리 자체가 링크인지 `lstat` 으로 본다.
#[cfg(unix)]
fn link_refused(dest: &str, e: std::io::Error) -> PlatformError {
    let itself = || std::fs::symlink_metadata(dest).is_ok_and(|m| m.file_type().is_symlink());
    if e.raw_os_error() == Some(libc::ELOOP) && itself() {
        PlatformError::refused(
            "쓸 자리가 링크입니다 — 링크를 따라 쓰지 않았습니다".into(),
            "the place to write is a link — nothing was written through it".into(),
        )
    } else {
        PlatformError::io(dest, e)
    }
}

/// [`open_place`] 가 연 파일 하나에 본문 · 수정 시각 · 읽기 전용 · OS 메타데이터를 차례로 쓴다(Unix) — 이름으로
/// 다시 풀지 않는다. 차례는 앞과 같다: 본문 → 수정 시각 → 읽기 전용 → 소유자 → mode → 확장 속성. 읽기 전용을
/// mode 보다 먼저 거는 것은 둘 다 있으면 더 구체적인 mode 가 이겨야 하기 때문이고, 소유자 → mode → 확장 속성
/// 차례는 `meta` 가 정한다(chown 이 setuid · setgid 와 `security.capability` 를 지운다).
#[cfg(unix)]
fn write_opened(
    f: &std::fs::File,
    dest: &str,
    content: &[u8],
    meta: &FileMeta,
    report: &mut RestoreReport,
) -> Result<(), PlatformError> {
    use std::io::Write;
    let mut w = f;
    w.write_all(content)
        .map_err(|e| PlatformError::io(dest, e))?;
    report.restored.push("content".into());
    restore_mtime_onto(f, meta, report);
    report.lose(
        "btime",
        remedy_sdk::i18n::t(
            "이 운영체제에서는 이 값을 바꿀 수 없습니다",
            "this operating system cannot set this value",
        ),
    );
    // 푸는 쪽은 부르지 않는다 — `set_readonly(false)` 는 0o666 이 되어 원래보다 넓어진다.
    match meta.readonly {
        Some(true) => {
            let mut p = f
                .metadata()
                .map_err(|e| PlatformError::io(dest, e))?
                .permissions();
            p.set_readonly(true);
            match f.set_permissions(p) {
                Ok(()) => report.restored.push("readonly".into()),
                Err(e) => report.lose("readonly", e.to_string()),
            }
        }
        Some(false) => report.restored.push("readonly".into()),
        None => {}
    }
    crate::meta::restore_onto(f, meta, report);
    Ok(())
}

/// 담아 둔 수정 시각을 연 파일에 되돌린다(`futimens`).
#[cfg(unix)]
fn restore_mtime_onto(f: &std::fs::File, meta: &FileMeta, report: &mut RestoreReport) {
    let Some(secs) = meta.mtime_unix else {
        return;
    };
    match system_time(secs, meta.mtime_nanos.unwrap_or(0)) {
        Some(t) => match f.set_modified(t) {
            Ok(()) => report.restored.push("mtime".into()),
            Err(e) => report.lose("mtime", e.to_string()),
        },
        None => report.lose(
            "mtime",
            remedy_sdk::i18n::t(
                "표현할 수 없는 시각입니다",
                "the timestamp cannot be represented",
            ),
        ),
    }
}

impl PlatformWrite for FsRestore {
    fn backend_name(&self) -> &'static str {
        "fs"
    }

    fn plan_restore(&self, dest: &str, meta: &FileMeta) -> RestoreReport {
        let mut r = RestoreReport::default();
        r.restored.push("content".into());
        if meta.mtime_unix.is_some() {
            r.restored.push("mtime".into());
        }
        if meta.readonly.is_some() {
            r.restored.push("readonly".into());
        }
        if meta.sddl.is_some() && cfg!(windows) {
            r.restored.push("sddl".into());
        }
        if cfg!(unix) {
            plan_owner_and_mode(meta, &mut r);
        }
        note_cross_platform(meta, &mut r);
        // `ctime`(inode 변경 시각)은 어디에서도 설정할 수 없다. 커널이 우리가
        // 하는 쓰기 자체로 갱신한다.
        r.lose(
            "ctime",
            remedy_sdk::i18n::t(
                "운영체제가 관리하는 값이라 복원할 수 없습니다",
                "the operating system owns this value; it cannot be restored",
            ),
        );
        // **btime 은 플랫폼이 갈린다.** Unix 에는 설정 syscall 이 없고 Windows
        // 에는 `SetFileTime` 이 있다. 한동안 양쪽에 Unix 의 사실을 적어 두어
        // 되돌릴 수 있는 것을 못 한다고 보고했다 (2026-08-28 v1 점검, G2).
        match (cfg!(windows), meta.btime_unix) {
            (true, Some(_)) => r.restored.push("btime".into()),
            (true, None) => r.lose(
                "btime",
                remedy_sdk::i18n::t(
                    "격리할 때 생성 시각을 담지 않았습니다",
                    "the creation time was not captured at quarantine",
                ),
            ),
            (false, _) => r.lose(
                "btime",
                remedy_sdk::i18n::t(
                    "이 운영체제에서는 이 값을 바꿀 수 없습니다",
                    "this operating system cannot set this value",
                ),
            ),
        }
        // 여유 공간. **부족하면 파괴를 시작하지 않는다** (설계-00 §5-2).
        let space = crate::disk::available(dest);
        match space.fits(0) {
            Some(_) => {}
            None => r.lose(
                remedy_sdk::i18n::t("여유 공간 확인", "free space check"),
                space.describe(),
            ),
        }
        if std::path::Path::new(dest).exists() {
            r.lose(
                remedy_sdk::i18n::t("기존 파일", "existing file"),
                remedy_sdk::i18n::t(
                    "그 경로에 이미 파일이 있습니다. 복원하면 덮어씁니다",
                    "a file is already there; restoring would overwrite it",
                ),
            );
        }
        r
    }

    fn restore_file(
        &self,
        dest: &str,
        content: &[u8],
        meta: &FileMeta,
    ) -> Result<RestoreReport, PlatformError> {
        let path = std::path::Path::new(dest);
        let mut report = RestoreReport::default();

        // 원본이 있던 디렉터리째 지워졌을 수 있다. 그것도 복원의 일부다.
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                std::fs::create_dir_all(dir).map_err(|e| PlatformError::io(dest, e))?;
            }
        }

        // Unix 는 마지막 성분을 **한 번 열고** 그 파일 하나로 끝까지 다룬다(이슈 #172). Windows 는 앞과 같이 이름으로
        // 쓴다.
        #[cfg(unix)]
        {
            let f = open_place(dest, meta)?;
            write_opened(&f, dest, content, meta, &mut report)?;
        }
        #[cfg(not(unix))]
        write_by_name(path, dest, content, meta, &mut report)?;
        note_cross_platform(meta, &mut report);
        // btime 은 위에서 플랫폼마다 한 번 적었다. 1.26.0 은 여기서 조건 없이 한 번 더 적어 Unix 에서는 두 번,
        // Windows 에서는 되돌린 btime 이 lost 에도 섰다 — 복원 뒤 화면이 '계획이 되돌린다고 했는데 못 된 것' 을
        // 찍으면서(이슈 #172 ①) 그 줄이 Windows 의 모든 파일 복원에 거짓 '복원 불가 btime' 이 될 뻔했다.
        report.lose(
            "ctime",
            remedy_sdk::i18n::t(
                "운영체제가 관리하는 값이라 복원할 수 없습니다",
                "the operating system owns this value; it cannot be restored",
            ),
        );
        Ok(report)
    }

    /// 경로를 성분마다 `lstat` 해 링크를 본다(`link_hit`). 상대 경로는 지금 폴더에서 푼다 — 쓰기도 그렇게 푼다.
    ///
    /// 이 물음과 실제 쓰기 사이에 **마지막 성분**을 링크 · 하드 링크로 바꾸면 쓰기가 따라가지 않고 실패한다 — 쓰기는
    /// 그 자리를 `O_NOFOLLOW` 로 한 번 열고 그 파일 하나로 끝까지 다룬다(`open_place`). 남는 한계는 **가운데
    /// 성분**이다 — 쓰기가 부모 폴더를 이름으로 풀므로, 그 사이에 가운데 성분을 링크로 바꾸면 그 너머에서 연다. 성분마다
    /// `openat(O_NOFOLLOW)` 로 걷는 길은 std 에 없다. 복원은 계획과 쓰기 직전에 두 번 물어 그 창을 좁힌다(`remedy-core`
    /// 의 복원).
    #[cfg(unix)]
    fn link_on_the_way(
        &self,
        place: &str,
        last: LastLink,
    ) -> Result<Option<LinkHit>, PlatformError> {
        let p = std::path::Path::new(place);
        let abs = if p.is_absolute() {
            p.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| PlatformError::io(place, e))?
                .join(p)
        };
        link_hit(&abs, last, &mut lstat_node).map_err(|e| PlatformError::io(place, e))
    }

    /// 그 자리를 `lstat` 해(링크를 따라가지 않는다) [`extract_dir_hit`] 로 보고, 그 자리(없으면 가장 가까운 있는 위
    /// 폴더)를 푼 실제 경로의 성분을 뿌리까지 [`above_hit`] 로 본다. 위 폴더를 실제 경로로 보는 까닭 — 가는 길의 링크는
    /// `link_on_the_way` 가 이미 가렸고, 적힌 경로의 root 링크(Fedora Silverblue 의 `/root` → `var/roothome` 등)를
    /// 그대로 보면 링크 자체의 mode(0777)로 거짓으로 막는다. 그래서 따라간 root 링크 앞의 적힌 성분(사용자 폴더 안의
    /// root 폴더에 놓인 root 링크면 그 사용자 폴더)은 보지 않는다 — 남는 가운데 성분 경쟁의 한 꼴이다(`remedy-core` 의
    /// 복원). 지금 계정은 `/proc/self/status` 의 실효 uid 다 — 읽지 못하면 확인하지 못한 것이다.
    #[cfg(unix)]
    fn extract_dir_problem(&self, dir: &str) -> Result<Option<ExtractDirHit>, PlatformError> {
        use std::os::unix::fs::MetadataExt;
        let me = crate::read::effective_uid().ok_or_else(|| {
            PlatformError::refused(
                "지금 계정의 실효 uid 를 읽지 못했습니다(/proc/self/status)".into(),
                "could not read the effective uid of this account (/proc/self/status)".into(),
            )
        })?;
        // 끝의 `/` 는 뗀다 — 남기면 `lstat` 이 그 자리의 링크를 따라간다.
        let at = match dir.trim_end_matches('/') {
            "" => "/",
            d => d,
        };
        match std::fs::symlink_metadata(at) {
            Ok(md) => {
                let hit = extract_dir_hit(md.file_type().is_dir(), md.uid(), md.mode(), me);
                if hit.is_some() {
                    return Ok(hit);
                }
            }
            Err(e) if is_missing(&e) => {}
            Err(e) => return Err(PlatformError::io(dir, e)),
        }
        let real = nearest_real(at).map_err(|e| PlatformError::io(dir, e))?;
        for folder in real.ancestors() {
            let md = std::fs::symlink_metadata(folder).map_err(|e| PlatformError::io(dir, e))?;
            if let Some(hit) = above_hit(&shown(folder), md.uid(), md.mode(), me) {
                return Ok(Some(hit));
            }
        }
        Ok(None)
    }

    /// 0755 로 만든다 — umask 와 겹쳐도 group · other 쓰기가 생기지 않는다(1.26.0 은 첫 쓰기가 기본 umask 022 로 같은
    /// 권한을 냈다). 없는 위 폴더도 같은 권한으로 만든다.
    #[cfg(unix)]
    fn make_extract_dir(&self, dir: &str) -> Result<(), PlatformError> {
        use std::os::unix::fs::DirBuilderExt;
        const MODE: u32 = 0o755;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(MODE)
            .create(dir)
            .map_err(|e| PlatformError::io(dir, e))
    }

    fn quarantine_read(&self, path: &str) -> Result<(Vec<u8>, FileMeta), PlatformError> {
        // 메타데이터를 **먼저** 뜬다. 본문을 읽는 동안 무언가가 파일을 건드리면
        // 뜬 메타데이터와 담은 바이트가 어긋나는데, 그 순서라야 어긋남이
        // "메타는 이전 것" 쪽으로 기울고 복원이 더 보수적이 된다.
        let meta = capture_meta(path)?;
        let content = std::fs::read(path).map_err(|e| PlatformError::io(path, e))?;
        Ok((content, meta))
    }

    fn exists(&self, path: &str) -> bool {
        // `metadata` 가 아니라 `symlink_metadata` 다. 심볼릭 링크가 끊긴 곳을
        // 가리키면 `metadata` 는 "없다" 고 하는데, 지워야 할 링크 자체는 있다.
        std::fs::symlink_metadata(path).is_ok()
    }

    fn destroy_file(&self, path: &str) -> Result<(), PlatformError> {
        // 읽기 전용 속성을 미리 풀지 않는다. Rust 의 `remove_file` 은 Windows 에서
        // `FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE` 를 써서 그 속성을 무시하고
        // 지운다 — 풀어 주는 코드를 덧대면 **죽은 코드**이고, Unix 에서는
        // `set_readonly(false)` 가 0o666 이 되어 오히려 권한을 넓힌다.
        //
        // 처음에는 방어적으로 풀어 뒀는데, 역검증에서 그 코드를 빼도 시험이
        // 그대로 통과해 죽은 코드임이 드러났다.
        std::fs::remove_file(path).map_err(|e| PlatformError::io(path, e))
    }

    // ── 파일 기반 Op (P7) ─────────────────────────────────────
    //
    // **여기 있는 이유**: 텍스트 줄·JSON·바로가기·대체 스트림은 OS 고유가
    // 아니라 파일 조작이다. `Live` 는 WOW64 경로 매핑만 얹어 이것을 부른다.

    fn text_line_read(&self, path: &str, line_no: u32) -> Result<String, PlatformError> {
        let text = read_text(path)?;
        nth_line(&text, line_no).ok_or(PlatformError::refused(
            "그 줄이 없습니다".into(),
            "there is no such line".into(),
        ))
    }

    fn text_line_remove(
        &self,
        path: &str,
        line_no: u32,
        expect: &str,
    ) -> Result<(), PlatformError> {
        let text = read_text(path)?;
        let after = remove_text_line(&text, line_no, expect).ok_or(PlatformError::refused(
            "그 자리의 줄이 계획과 다릅니다 — 아무것도 지우지 않았습니다".into(),
            "the line at that position differs from the plan — nothing was removed".into(),
        ))?;
        std::fs::write(path, after).map_err(|e| PlatformError::io(path, e))
    }

    fn text_line_restore(&self, path: &str, line_no: u32, line: &str) -> Result<(), PlatformError> {
        let text = read_text(path).unwrap_or_default();
        // 그 번호의 줄이 담아 둔 줄이면 이미 돌아와 있다 — 넣지 않는다. cron 줄의 복원(`linux.rs` 의
        // `persistence_restore`)과 같은 규약이고, 견주는 꼴은 지우기와 같다([`same_text_line`]). 1.25.3 은 그
        // 번호를 보지 않고 넣어, 같은 격리물을 두 번 복원하거나 담기만 하고 지우기 전에 멈춘 회차를 복원하면 그
        // 줄이 두 번이 됐다. 복원이 한 파일의 줄을 위 줄부터 넣으므로(`remedy-core` 의 복원 차례) 그 번호에 있는
        // 같은 줄이 곧 돌아온 줄이다.
        //
        // 남는 한계 둘.
        // - 복원할 때 그 번호에 오는 줄, 곧 원본에서 그 줄 아래로 처음 나오는 지우지 않은 줄이 같은 내용이면 그
        //   줄을 돌아온 줄로 읽어 넣지 않는다 — 같은 줄은 보통 둘 다 증거라 함께 지운다.
        // - 담은 뒤 복원하기 전에 그 파일에 줄이 더해지거나 빠졌으면 — 멈춘 회차를 이어 도는 사이든(그 줄이
        //   다른 번호로 옮겨 가 지우기가 거부된 엔트리), 이어 돌지 않았든, 치료 뒤든 — 그 번호에 다른 줄이 와
        //   있어 한 번 더 넣는다. 파일이 그 번호보다 짧으면 끝에 붙이고([`insert_text_line`]), 다시 복원하면 또
        //   붙인다. 검사와 치료 사이에 옮겨 간 줄은 여기 들지 않는다 — 담기는 계획의 줄과 견주지 않고 그 번호에
        //   그때 있던 줄을 담으므로, 지우기가 거부되면 담은 줄이 그 번호에 그대로 있다.
        if nth_line(&text, line_no).is_some_and(|cur| same_text_line(&cur, line)) {
            return Ok(());
        }
        let after = insert_text_line(&text, line_no, line);
        std::fs::write(path, after).map_err(|e| PlatformError::io(path, e))
    }

    fn structured_remove_key(&self, path: &str, key_path: &str) -> Result<(), PlatformError> {
        let text = read_text(path)?;
        let after = json_remove_key(&text, key_path).ok_or(PlatformError::refused(
            "그 키가 없거나 JSON 이 아닙니다 — 아무것도 고치지 않았습니다".into(),
            "the key is missing or the file is not JSON — nothing was changed".into(),
        ))?;
        std::fs::write(path, after).map_err(|e| PlatformError::io(path, e))
    }

    fn structured_set_key(
        &self,
        path: &str,
        key_path: &str,
        value: &str,
    ) -> Result<(), PlatformError> {
        let text = read_text(path)?;
        let after = json_set_key(&text, key_path, value).ok_or(PlatformError::refused(
            "그 키가 없거나 JSON 이 아닙니다 — 만들지 않습니다".into(),
            "the key is missing or the file is not JSON — it is not created".into(),
        ))?;
        std::fs::write(path, after).map_err(|e| PlatformError::io(path, e))
    }

    fn stream_read(&self, target: &str) -> Result<Vec<u8>, PlatformError> {
        std::fs::read(target).map_err(|e| PlatformError::io(target, e))
    }

    fn stream_delete(&self, target: &str) -> Result<(), PlatformError> {
        // 스트림만 지운다. 호스트 파일은 남는다.
        std::fs::remove_file(target).map_err(|e| PlatformError::io(target, e))
    }

    fn shortcut_strip_args(&self, path: &str, expect: &str) -> Result<(), PlatformError> {
        let before = std::fs::read(path).map_err(|e| PlatformError::io(path, e))?;
        // 인자 항목이 아예 없으면 목표 상태는 이미 이루어졌다.
        let Some(now) = shortcut_arguments(&before) else {
            return Ok(());
        };
        if !same_args(&now, expect) {
            return Err(PlatformError::refused(
                "그 바로가기의 인자가 계획과 다릅니다 — 아무것도 지우지 않았습니다".into(),
                "the shortcut's arguments differ from the plan — nothing was removed".into(),
            ));
        }
        let Some(after) = strip_shortcut_arguments(&before) else {
            return Ok(());
        };
        std::fs::write(path, &after).map_err(|e| PlatformError::io(path, e))
    }

    // ── 디렉터리 ──────────────────────────────────────────────

    fn is_dir(&self, path: &str) -> bool {
        std::fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false)
    }

    fn dir_read(&self, path: &str) -> Result<(Vec<u8>, DirIndex), PlatformError> {
        let root = std::path::Path::new(path);
        let mut index = DirIndex::default();
        let mut body = Vec::new();
        walk_dir(root, root, &mut index, &mut body)?;
        // 순서를 고정한다. 파일 시스템의 열거 순서는 보장되지 않고, 그러면 같은
        // 디렉터리를 두 번 담을 때 컨테이너 바이트가 달라져 결정성 검사가
        // 흔들린다.
        index.dirs.sort();
        Ok((body, index))
    }

    fn dir_destroy(&self, path: &str) -> Result<(), PlatformError> {
        // **재해석점을 따라가지 않는다.** 루트 자체가 접합점이면 `remove_dir_all`
        // 이 그 너머를 지운다 — 확장 디렉터리 자리에 `C:\Windows` 를 가리키는
        // 접합점을 심어 두는 것으로 이 Op 이 OS 파괴 도구가 된다.
        let md = std::fs::symlink_metadata(path).map_err(|e| PlatformError::io(path, e))?;
        if md.file_type().is_symlink() {
            return Err(PlatformError::refused(
                "대상이 재귀 삭제할 디렉터리가 아니라 재해석점입니다".into(),
                "the target is a reparse point, not a directory to delete recursively".into(),
            ));
        }
        std::fs::remove_dir_all(path).map_err(|e| PlatformError::io(path, e))
    }

    fn dir_restore(
        &self,
        path: &str,
        content: &[u8],
        index: &DirIndex,
    ) -> Result<RestoreReport, PlatformError> {
        let root = std::path::Path::new(path);
        let mut report = RestoreReport::default();
        std::fs::create_dir_all(root).map_err(|e| PlatformError::io(path, e))?;
        for d in &index.dirs {
            if !rel_is_contained(d) {
                return Err(PlatformError::refused(
                    "목차가 루트 밖을 가리킵니다 — 되돌리지 않습니다".into(),
                    "the table of contents points outside the root — not restoring".into(),
                ));
            }
            std::fs::create_dir_all(root.join(d)).map_err(|e| PlatformError::io(path, e))?;
        }
        let mut off = 0usize;
        for f in &index.files {
            if !rel_is_contained(&f.rel) {
                return Err(PlatformError::refused(
                    "목차가 루트 밖을 가리킵니다 — 되돌리지 않습니다".into(),
                    "the table of contents points outside the root — not restoring".into(),
                ));
            }
            let end = off
                .checked_add(f.size as usize)
                .filter(|e| *e <= content.len())
                .ok_or(PlatformError::refused(
                    "목차가 본문 길이와 맞지 않습니다".into(),
                    "the table of contents does not match the body length".into(),
                ))?;
            let dest = root.join(&f.rel);
            let r = self.restore_file(&dest.to_string_lossy(), &content[off..end], &f.meta)?;
            report.lost.extend(r.lost);
            off = end;
        }
        report.restored.push("content".into());
        Ok(report)
    }
}

/// 하위를 훑어 목차와 본문을 만든다.
///
/// **재해석점을 만나면 통째로 거부한다.** 따라가면 담는 것이 확장 디렉터리가
/// 아니게 되고(임의 경로 읽기), 따라가지 않고 건너뛰면 백업이 불완전한 채로
/// 파괴가 진행된다. 둘 다 나쁘므로 세 번째 답을 고른다 — 아무것도 하지 않는다.
///
/// **힙의 스택으로 걷는다.** 재귀였을 때는 아주 깊은 트리가 호출 스택을 넘겨
/// `abort` 로 죽었다 — 그러면 훅이 있어도 남는 것은 "스택 넘침" 한 줄이다
/// (2026-09-06 관측성 검토 §1). 방문 순서는 재귀와 같다: 폴더의 항목을 이름순으로,
/// 하위 폴더는 만나는 자리에서 바로 내려간다. 깊이는 [`MAX_DIR_DEPTH`] 까지.
fn walk_dir(
    root: &std::path::Path,
    dir: &std::path::Path,
    index: &mut DirIndex,
    body: &mut Vec<u8>,
) -> Result<(), PlatformError> {
    let show = |p: &std::path::Path| p.to_string_lossy().to_string();
    let list =
        |d: &std::path::Path| -> Result<std::vec::IntoIter<std::path::PathBuf>, PlatformError> {
            let mut kids: Vec<std::path::PathBuf> = std::fs::read_dir(d)
                .map_err(|e| PlatformError::io(show(d), e))?
                .map(|e| e.map(|e| e.path()))
                .collect::<Result<_, _>>()
                .map_err(|e| PlatformError::io(show(d), e))?;
            kids.sort();
            Ok(kids.into_iter())
        };
    // 프레임 하나가 폴더 하나 — 재귀의 호출 프레임을 힙에 둔 것이다.
    let mut frames: Vec<std::vec::IntoIter<std::path::PathBuf>> = vec![list(dir)?];
    while let Some(top) = frames.last_mut() {
        let Some(p) = top.next() else {
            frames.pop();
            continue;
        };
        let md = std::fs::symlink_metadata(&p).map_err(|e| PlatformError::io(show(&p), e))?;
        if md.file_type().is_symlink() {
            return Err(PlatformError::refused(
                "하위에 재해석점이 있습니다 — 담을 수도 지울 수도 없습니다".into(),
                "a reparse point sits below — it can be neither captured nor deleted".into(),
            ));
        }
        let rel = p
            .strip_prefix(root)
            .map_err(|_| {
                PlatformError::refused(
                    "훑는 중에 루트 밖으로 나갔습니다".into(),
                    "the walk left the root".into(),
                )
            })?
            .to_string_lossy()
            .replace('\\', "/");
        if md.is_dir() {
            if frames.len() >= MAX_DIR_DEPTH {
                return Err(PlatformError::refused(
                    "폴더가 너무 깊습니다 — 256단을 넘는 트리는 담지 않습니다".into(),
                    "the folder is too deep — a tree over 256 levels is not captured".into(),
                ));
            }
            index.dirs.push(rel);
            frames.push(list(&p)?);
        } else {
            let meta = capture_meta(&p.to_string_lossy())?;
            let bytes = std::fs::read(&p).map_err(|e| PlatformError::io(show(&p), e))?;
            index.files.push(DirEntry {
                rel,
                size: bytes.len() as u64,
                meta,
            });
            body.extend_from_slice(&bytes);
        }
    }
    Ok(())
}

/// 담을 폴더의 깊이 상한. Windows 의 경로 길이 제한 안에서 나올 수 있는 깊이보다
/// 훨씬 크다 — 이것에 걸리는 트리는 정상 소프트웨어가 만든 것이 아니다.
const MAX_DIR_DEPTH: usize = 256;

fn system_time(secs: i64, nanos: u32) -> Option<std::time::SystemTime> {
    let base = std::time::UNIX_EPOCH;
    if secs >= 0 {
        base.checked_add(std::time::Duration::new(secs as u64, nanos))
    } else {
        base.checked_sub(std::time::Duration::new(secs.unsigned_abs(), 0))?
            .checked_add(std::time::Duration::new(0, nanos))
    }
}

/// 지금 있는 파일의 메타데이터를 읽어 담는다. **격리할 때 쓴다.**
pub fn capture_meta(path: &str) -> Result<FileMeta, PlatformError> {
    let md = std::fs::metadata(path).map_err(|e| PlatformError::io(path, e))?;
    let (secs, nanos) = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| (d.as_secs() as i64, d.subsec_nanos()))
        .unzip();
    // 생성 시각. **못 되돌리는 플랫폼에서도 담는다** — 컨테이너를 다른 곳에서
    // 열어 볼 수 있고, 포착은 소급되지 않는다.
    let (bsecs, bnanos) = md
        .created()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| (d.as_secs() as i64, d.subsec_nanos()))
        .unzip();
    let mut meta = FileMeta {
        mtime_unix: secs,
        mtime_nanos: nanos,
        btime_unix: bsecs,
        btime_nanos: bnanos,
        readonly: Some(md.permissions().readonly()),
        ..Default::default()
    };
    // **포착은 소급되지 않는다.** 격리하면서 담아 두지 않은 것은, 이미 만들어진
    // 컨테이너에 영영 없다 (설계-02 §9).
    crate::meta::capture_into(path, &mut meta);
    Ok(meta)
}

#[cfg(test)]
mod tests;
