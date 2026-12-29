//! 계획기 가드 (설계-03 §3·§4, 설계-09 P3).
//!
//! **거부는 계획 단계에서 일어난다.** 실행 중에 막으면 이미 일부는 지워진 뒤다.
//!
//! # P3 에는 Op 가 없는데 왜 지금 만드는가
//!
//! Op 첫 등장은 P6(`file.quarantine_only`)이고 `apply` 도 P6 이다(설계-09 §3.2·§3.4).
//! 그래서 이 가드들은 지금 **조작한 입력**으로만 검증된다 — 설계-09 §3.5 가 G5·G6·G7
//! 의 최초 의미 Phase 를 P3 으로 두고 비고에 "조작 입력" 이라 적은 이유다.
//!
//! 순서가 반대면 안 된다. 파괴를 만들 수 있게 해 둔 뒤 가드를 붙이면, 그 사이의
//! 모든 커밋이 가드 없는 파괴 경로를 갖는다. **가드가 파괴보다 먼저** 라는 순서
//! 자체가 안전장치다 (설계-09 §2).
//!
//! # 실행 단계에서 한 번 더 — [`recheck`]
//!
//! 실행기는 계획을 **누가 만들었든** 받는다(`apply --plan` · `resume`). 그래서 실행 직전에
//! 계획 파일과 이 기계만으로 확인되는 것(보호 목록 · 상한 · 계획에 적힌 동작별 상한 · 대상의
//! 모양 · 근거)을 다시 댄다. 두 단계는 **같은 동작별 검사**(`check_action`)를 지난다 —
//! 계획 단계를 지난 계획은 실행 단계도 지난다는 것이 구조로 선다. 증거가 있어야 확인되는
//! 것(증거 그룹 수 · 재귀 삭제의 파생 경로와 근거 위치)은 계획 단계에만 있다.

use crate::limits::Limits;
use crate::protect::{Protected, Protection};
use remedy_sdk::artifact::Action;
use remedy_sdk::catalog::{Op, Platform};
use remedy_sdk::normalize;
use std::collections::BTreeMap;

/// 가드가 막은 이유. **감사 로그에 그대로 남는다.**
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// 어느 게이트인가. 설계-03 §10 의 G 번호.
    pub gate: &'static str,
    /// 문제가 있는 Action. 계획 전체가 문제라면 `None`.
    pub seq: Option<u32>,
    pub message: String,
}

impl std::fmt::Display for Violation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.seq {
            Some(s) => write!(f, "[{}] Action #{s}: {}", self.gate, self.message),
            None => write!(f, "[{}] {}", self.gate, self.message),
        }
    }
}

/// 계획을 검사할 때 알아야 하는 것들.
pub struct Context<'a> {
    pub limits: &'a Limits,
    pub protected: &'a Protected,
    /// 이 실행의 증거 그룹 수. 룰 과광범위 탐지용이다.
    pub group_count: usize,
    /// 읽기 권한 상한 (설계-02 §2). **여기 밖은 지울 수도 없다.**
    pub scan_roots: Vec<String>,
    /// 경로 비교 규칙. 대소문자를 접을지가 여기서 갈린다.
    pub platform: Platform,
    /// 증거에서 파생된 경로(capture)의 집합. 재귀 삭제는 여기 있는 것만 겨눌 수 있다.
    pub derived_paths: Vec<String>,
    /// 증거 id → 그 증거가 가리키는 경로.
    ///
    /// 재귀 삭제의 `guard` 조건이 이것을 요구한다 — **그 디렉터리 안에서 악성으로
    /// 판정된 것이 최소 1개** 확인되어야 한다 (설계-03 §4). `because` 가 비어
    /// 있지 않다는 것만으로는 부족하다. 근거가 **엉뚱한 곳**을 가리켜도 통과하기
    /// 때문이다.
    pub evidence_path: BTreeMap<String, String>,
}

impl Context<'_> {
    /// 이 문맥에서 실행 단계 다시 검사가 받는 것만 떼어 낸다 — 계획 단계도 동작마다 이것으로
    /// `check_action` 을 지난다.
    pub fn shared(&self) -> Recheck<'_> {
        Recheck {
            limits: self.limits,
            protected: self.protected,
            platform: self.platform,
            scan_roots: Some(&self.scan_roots),
        }
    }
}

/// 실행 단계 다시 검사가 아는 것 — **계획 파일과 이 기계만으로** 정해진다.
pub struct Recheck<'a> {
    /// 이 실행의 상한.
    pub limits: &'a Limits,
    /// **이 기계**의 보호 목록. 계획에 적힌 기계가 아니다.
    pub protected: &'a Protected,
    /// 경로 비교 규칙 — 이 기계의 것.
    pub platform: Platform,
    /// 읽기 상한. 어느 자리에서 왔는지(같은 실행의 검사 · `--plugin` 룰 · 계획에 실린 값)는 부르는 쪽이
    /// 가른다 — 자리마다 믿는 정도가 다르다. **`None` 과 빈 목록은 같다** — 상한이 없는 것이 아니라 알 수
    /// 없는 것이고, 상한을 대야 하는 동작([`needs_read_ceiling`])은 모두 막힌다.
    pub scan_roots: Option<&'a [String]>,
}

/// 계획 전체를 검사한다. **하나라도 걸리면 계획이 거부된다.**
///
/// 위반을 모아서 돌려주는 이유: 첫 번째만 알려 주면 고치고 다시 돌리기를 반복하게
/// 되고, 그 사이 무엇이 더 걸릴지 알 수 없다.
pub fn check(actions: &[Action], cx: &Context) -> Vec<Violation> {
    let shared = cx.shared();
    let mut v = Vec::new();
    v.extend(check_groups(cx));
    for a in actions {
        v.extend(check_action(a, &shared));
        v.extend(check_recursive_evidence(a, cx));
    }
    v.extend(check_totals(actions, cx.limits));
    v
}

/// 실행 직전에 계획을 **다시** 검사한다. 하나라도 걸리면 계획 전체를 받지 않는다 — 위반은
/// 모아서 돌려준다([`check`] 와 같은 이유).
///
/// 동작마다 계획 단계와 같은 `check_action` 을 지나고, 끝에 총량 상한을 센다. 총량은
/// **계획이 적은 해시 · 크기 칸 없이** 센다 — 계획기는 그 칸을 채우지 않으므로 계획기가 만든
/// 계획은 결과가 같고, 칸에 적힌 값으로 상한이 넓어지지 않는다.
pub fn recheck(actions: &[Action], cx: &Recheck) -> Vec<Violation> {
    let mut v = Vec::new();
    for a in actions {
        v.extend(check_action(a, cx));
    }
    let counted: Vec<Action> = actions
        .iter()
        .map(|a| Action {
            sha256: None,
            size: None,
            ..a.clone()
        })
        .collect();
    v.extend(check_totals(&counted, cx.limits));
    v
}

/// 동작 하나의 검사 — **계획 단계와 실행 단계가 같은 함수를 지난다.** 한쪽에만 검사를 더하면
/// 두 단계가 갈라지고, 그러면 계획 단계를 지난 계획이 실행 단계에서 걸리거나 그 반대가 된다.
fn check_action(a: &Action, cx: &Recheck) -> Vec<Violation> {
    let mut v = Vec::new();
    v.extend(check_because(a));
    match held_back(a, cx.protected) {
        // 견줄 수 없는 대상에 상한 · 보호 목록을 대면 뜻 없는 사유가 덧붙는다.
        Some(message) => v.push(Violation {
            gate: "G6",
            seq: Some(a.seq),
            message,
        }),
        None => {
            v.extend(check_ceiling(a, cx.scan_roots, cx.platform));
            v.extend(check_protected(a, cx.protected));
        }
    }
    v.extend(check_protected_process(a, cx.protected));
    if let Some(roots) = cx.scan_roots {
        v.extend(check_not_a_scan_root(a, roots, cx.platform));
    }
    v.extend(check_stamped(a, cx.limits));
    v
}

/// 가드 사유를 **두 언어로 짓는다.**
///
/// # 왜 조각을 잇지 않는가
///
/// 수와 낱말의 순서가 언어마다 달라, 조각만 번역하면 어느 한쪽이 반드시
/// 어그러진다. 양쪽 문장을 통째로 짓고 여기서 고른다.
///
/// # 왜 이 파일에 이것이 필요했나 (2026-09-16)
///
/// 가드 사유는 종료 코드 5 로 **고객에게 간다.** 그런데 콘솔 캡처가 밟는 것은
/// `G5` 하나뿐이라, 나머지 열여덟은 영어로 돌려도 한국어로 나오는 것을 아무도
/// 보지 못했다. 아래 시험 모듈의 `check` 래퍼가 그것을 드러냈다.
/// **`derive.rs` 도 쓴다** — 미룬 사유(`deferred[*].reason`)가 같은 문제를
/// 가졌고, 같은 이유로 캡처가 그 자리를 밟지 않는다.
/// **`Lang::pick` 의 껍데기다** — 이 크레이트 안의 호출 스물몇을 그대로 두려고
/// 이름만 남겼다.
///
/// 09-16 에 잠깐 `i18n::t_owned` 를 새로 만들었는데, `pick` 이 이미 같은 일을
/// 하고 저장소 서른여섯 곳이 그것을 쓰고 있었다. **있는 것을 못 보고 만든
/// 중복이라 지웠다.**
pub(crate) fn ko_en(ko: String, en: String) -> String {
    remedy_sdk::i18n::current().pick(ko, en)
}

/// **G7 — 증거 추적성.** 근거 없는 Action 은 존재할 수 없다.
///
/// `because` 가 비면 "왜 지웠는가" 에 답할 수 없다. 오탐 신고를 받았을 때 그
/// 답이 없으면 무엇이 잘못됐는지 밝힐 방법이 없고, 같은 사고가 반복된다.
fn check_because(a: &Action) -> Option<Violation> {
    if !a.because.is_empty() {
        return None;
    }
    let op = a.op.id();
    Some(Violation {
        gate: "G7",
        seq: Some(a.seq),
        message: ko_en(
            format!("because 가 비어 있습니다. '{op}' 를 왜 수행하는지 가리키는 증거가 최소 하나 있어야 합니다"),
            format!("`because` is empty; '{op}' needs at least one piece of evidence saying why it runs"),
        ),
    })
}

/// 계획의 대상이 무엇으로 생겼는가.
///
/// **`scan_roots` 는 파일 경로의 상한이다.** 레지스트리 값과 예약 작업의 등록
/// 경로는 파일 시스템 밖에 있으므로 그 상한에 담기지 않는다. 그것들을 경로처럼
/// 대조하면 언제나 밖으로 판정된다 — 실제로 그랬고, 게이트를 P7 로 올리는
/// 순간 청정 코퍼스에서 `persistence.disable` 200여 건이 전부 G6 위반으로 나왔다.
/// 설계-02 §4 가 이미 그렇게 적고 있다 — *"레지스트리 읽기처럼 경로 개념이
/// 없는 대상에는 적용되지 않는다"*. **코드가 문서를 따라가지 못했고, 게이트를
/// 올리기 전에는 그 차이를 잴 자리가 없었다.**
/// P6 까지는 계획될 수 있는 Op 이 `file.quarantine_only` 하나뿐이라 드러나지
/// 않았다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// 파일 시스템 경로. 상한은 `scan_roots` 다.
    Path,
    /// `<하이브>\<키>[\<값>]`.
    Registry,
    /// 예약 작업 등록 경로 (`\Microsoft\Windows\...`).
    Task,
    /// 셋 중 어느 것도 아니다. **모르는 모양은 허용하지 않는다.**
    Unknown,
}

fn shape_of(target: &str, platform: Platform) -> Shape {
    let head = target.split('\\').next().unwrap_or("").to_ascii_uppercase();
    if matches!(
        head.as_str(),
        "HKLM" | "HKCU" | "HKU" | "HKEY_LOCAL_MACHINE" | "HKEY_CURRENT_USER" | "HKEY_USERS"
    ) {
        return Shape::Registry;
    }
    let b = target.as_bytes();
    let win_abs = b.len() >= 3 && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/');
    if win_abs || target.starts_with("\\\\") {
        return Shape::Path;
    }
    if platform != Platform::Windows && target.starts_with('/') {
        return Shape::Path;
    }
    // 역슬래시 하나로 시작하는 것은 예약 작업이다. UNC(`\\`)는 위에서 걸렀다.
    if target.starts_with('\\') {
        return Shape::Task;
    }
    Shape::Unknown
}

/// **읽기 상한 밖은 지울 수도 없다** (설계-02 §2·§4).
///
/// `scan_roots` 는 성능 최적화가 아니라 권한 상한이다. 그런데 파생 경로는
/// **공격자가 값에 영향을 줄 수 있다** — capture 가 엉뚱한 상위 경로로 잡히도록
/// 유도할 수 있고, 그것이 상한을 넘게 만들 수 있다면 그것은 상한이 아니다.
///
/// 평가기도 파생 경로를 검사해 그룹을 제외하지만, 여기서 한 번 더 본다.
/// 한 겹뿐인 경계는 그 한 겹이 뚫리면 없는 것과 같다.
///
/// # 파일 시스템 밖의 대상은 다른 상한을 받는다
///
/// 레지스트리 값과 예약 작업에는 `scan_roots` 에 해당하는 것이 없다. 그 대상들의
/// 상한은 **선언된 `subjects`** 다 — 수집기는 선언되지 않은 subject 를 열거하지
/// 않으므로, 계획에 그 대상이 들어와 있다는 것 자체가 상한 안에서 관측됐다는
/// 뜻이다. `because` 가 실재하는 증거를 가리키는지는 G6 의 다른 검사가 본다.
///
/// **그래서 이 함수는 "경로가 아니면 통과" 가 아니라 "아는 모양이면 통과" 다.**
/// 모르는 모양은 그대로 막는다 — 그러지 않으면 `scan_roots` 를 우회하는 길이
/// 모양 하나 바꾸는 것으로 열린다.
/// 이 Op 의 대상이 **`scan_roots` 와 무관하게 수집되는** subject 에서 오는가.
///
/// `10-manifest.md` 의 표가 그 목록이다 — `persistence` · `service` · `autorun` ·
/// `cert_store` 는 자리가 정해져 있어 플러그인이 위치를 선언할 이유가 없고, 선언하게 만들면
/// **위치를 틀린 플러그인이 조용히 0건을 보고한다.**
///
/// 수집이 그 상한을 안 받으면 제거도 안 받아야 한다. 한쪽만 걸면 "볼 수는 있는데
/// 지울 수는 없는" 대상이 생기고, 그것은 치료 전용 도구로서 앞뒤가 안 맞는다.
fn collected_from_a_fixed_place(op: Op) -> bool {
    matches!(
        op,
        Op::PersistenceDisable
            | Op::PersistenceDelete
            | Op::ServiceClearRecovery
            | Op::ServiceStop
            | Op::ServiceDisable
            | Op::ServiceDelete
            | Op::AutorunRemove
            // 인증서 저장소도 자리가 정해져 있다 — Windows 는 레지스트리,
            // Linux 는 `/usr/share/ca-certificates` 와
            // `/usr/local/share/ca-certificates` 다. 플러그인이 그 위치를 선언할
            // 이유가 없고, 선언하게 만들면 위치를 틀린 플러그인이 조용히 0건을
            // 보고한다 (설계-09 P12 후속).
            | Op::CertStoreRemove
            // ── 이름으로 지정하는 원복 넷 (`RESTORE_NAMED`) ──────────
            //
            // 넷 다 `Scoping::Fixed` subject 를 되돌린다. 플러그인은 그 자리를
            // 선언하지 않고 — 선언할 수도 없다 — `restore: [hosts]` 처럼
            // **이름**만 적는다.
            //
            // 2026-09-03 Linux 하네스가 이것을 밟았다. `restore: [hosts]` 가
            // G6 에 걸려 계획이 통째로 거부됐다:
            //
            //   [G6] '/etc/hosts' 이 읽기 상한 밖이다
            //
            // Windows 쪽 셋은 대상이 레지스트리 값이라 `shape_of` 에서 이미
            // 걸러져 여태 드러나지 않았다. `hosts` 만 양쪽에서 경로다.
            //
            // 아래 시험이 이 목록을 카탈로그에 묶는다 — 손으로 든 목록과
            // `Scoping` 이 갈라지면 그 자리에서 걸린다.
            | Op::HostsRestoreLine
            | Op::AvRestoreExclusions
            | Op::ProxyRestore
            | Op::FirewallRestoreRule
    )
}

/// 실행기가 대상을 **파일 시스템 경로로** 여는 Op 인가 — 이 Op 의 대상은 절대 경로 모양이어야 한다([`check_ceiling`]).
///
/// 갈래를 모두 적는다(`_` 없음) — 새 Op 을 더하면 여기서 정하지 않고는 컴파일되지 않는다. 플랫폼마다 대상이 레지스트리
/// 값 · 예약 작업 · 파일로 갈리는 Op(지속성 · 서비스 · 자동 실행 · 인증서 · 프록시 · 방화벽 · PATH)은 거짓이다.
fn opens_a_file(op: Op) -> bool {
    match op {
        Op::FileQuarantineOnly
        | Op::FileDelete
        | Op::FileDeleteOnReboot
        | Op::FileDeleteStream
        | Op::DirDeleteRecursive
        | Op::ShortcutStripArgs
        | Op::TextConfigRemoveLine
        | Op::HostsRestoreLine
        | Op::StructuredConfigRemoveKey
        | Op::StructuredConfigRestoreDefault
        | Op::BrowserExtRemove => true,
        Op::AvRestoreExclusions
        | Op::ProxyRestore
        | Op::FirewallRestoreRule
        | Op::RegistryDeleteValue
        | Op::RegistryStripValue
        | Op::RegistryRestoreDefault
        | Op::RegistryDeleteKey
        | Op::PersistenceDisable
        | Op::PersistenceDelete
        | Op::AutorunRemove
        | Op::EnvStripPath
        | Op::ProcessKill
        | Op::ServiceClearRecovery
        | Op::ServiceStop
        | Op::ServiceDisable
        | Op::ServiceDelete
        | Op::CertStoreRemove
        | Op::BootRestoreDefault => false,
    }
}

/// 이 파일 대상을 **지우지 않는 까닭** — 어느 룰 · 어느 상한으로도 달라지지 않는 셋이다.
///
/// | 무엇 | 왜 |
/// |---|---|
/// | 운영체제가 다른 자리로 풀 수 있는 표기 | 상한 · 보호 목록은 글자로 견주므로 판정한 자리와 여는 자리가 갈린다 |
/// | 우리의 격리물 · 저널 · 열쇠 | 되돌리는 유일한 수단이다([`Protected::holds_our_records`]) |
/// | 보호 디렉터리에 걸친 확장 폴더 | 폴더를 통째로 지우는 동작이다 — 재귀 삭제를 거기서 거절하는 것과 같다 |
///
/// **대상의 이름은 악성코드가 정한다.** 그래서 우리가 세우는 계획에서는 그 동작만 미루고 까닭을 남긴다
/// (`derive::hold_back`) — 계획 전체를 거절하면 이름 하나로 치료를 통째로 막을 수 있다. 남이 만든 계획에서 같은 것을
/// 만나면 받지 않는다([`check_action`]).
pub(crate) fn held_back(a: &Action, protected: &Protected) -> Option<String> {
    let target = a.target.as_deref()?;
    if shape_of(target, protected.platform()) != Shape::Path {
        return None;
    }
    if protected.refuses_spelling(target) {
        return Some(ko_en(
            format!(
                "'{target}' 의 표기는 운영체제가 다른 자리로 풀 수 있습니다('.' · '..' 성분, 이름 끝의 점, 겹친 구분자 등). \
                 상한 · 보호 목록과 견줄 수 없는 대상은 지우지 않습니다"
            ),
            format!(
                "the system may resolve '{target}' to another place as spelled (a '.' or '..' component, a \
                 trailing dot, doubled separators and the like); a target that cannot be compared with the \
                 ceiling and the protected list is not deleted"
            ),
        ));
    }
    if protected.holds_our_records(target) {
        return Some(ko_en(
            format!("'{target}' 은 remedy 의 치료 기록과 격리한 파일이 있는 자리입니다. 치료 전으로 되돌리는 데 필요하므로 지우지 않습니다"),
            format!("'{target}' is where remedy keeps its cleanup records and quarantined files. They are needed to undo a cleanup, so they are not deleted"),
        ));
    }
    if a.op == Op::BrowserExtRemove {
        let why = protected
            .check(target)
            .map(|p| p.to_string())
            .or_else(|| protected.contains_protected(target))?;
        return Some(ko_en(
            format!("확장 폴더 '{target}' 은 보호 대상에 걸칩니다({why}). 보호 대상에서는 폴더를 통째로 지우지 않습니다"),
            format!("the extension folder '{target}' touches a protected place ({why}); a folder is not deleted as a whole there"),
        ));
    }
    None
}

/// 이 동작이 읽기 상한(`scan_roots`)을 대야 하는가 — 대상이 파일 경로이고, 고정 자리에서 수집되는 Op 이
/// 아니다([`check_ceiling`] 이 상한을 대조하는 그 동작들이다). 레지스트리 값 · 예약 작업 · 대상 없는 동작 ·
/// 고정 자리 Op 은 상한을 쓰지 않는다.
///
/// 상한을 세우지 못한 실행 전 다시 검사가 이것으로 할 일 안내를 가른다.
pub fn needs_read_ceiling(a: &Action, platform: Platform) -> bool {
    a.target
        .as_deref()
        .is_some_and(|t| shape_of(t, platform) == Shape::Path)
        && !collected_from_a_fixed_place(a.op)
}

/// 대상의 모양과 읽기 상한. `roots` 가 `None`(실행 단계에서 상한을 세우지 못했을 때)이면 빈 목록과 같다 —
/// 모양은 그대로 보고, 상한을 대야 하는 동작은 막는다.
fn check_ceiling(a: &Action, roots: Option<&[String]>, platform: Platform) -> Option<Violation> {
    let target = a.target.as_deref()?;

    match shape_of(target, platform) {
        // 모양은 글자로 가른다 — 파일을 여는 Op 의 대상이 레지스트리 · 예약 작업 모양(`\Users\…` · `HKLM\..\…`)이면
        // 상한 대조를 비켜 가는데 실행기는 그것을 파일 경로로 연다(Windows 는 지금 드라이브의 뿌리에서 푼다).
        Shape::Registry | Shape::Task if opens_a_file(a.op) => {
            let op = a.op.info().id;
            return Some(Violation {
                gate: "G6",
                seq: Some(a.seq),
                message: ko_en(
                    format!(
                        "'{target}' — 파일을 다루는 동작({op})의 대상이 절대 경로가 아닙니다. \
                         상한을 대조할 수 없는 대상은 지우지 않습니다"
                    ),
                    format!(
                        "'{target}' — the target of a file action ({op}) is not an absolute path; \
                         a target whose ceiling cannot be checked is not deleted"
                    ),
                ),
            });
        }
        Shape::Registry | Shape::Task => return None,
        Shape::Unknown => {
            return Some(Violation {
                gate: "G6",
                seq: Some(a.seq),
                message: ko_en(
                    format!(
                        "'{target}' 은 절대 경로도 레지스트리 값도 예약 작업 등록 경로도 아닙니다. \
                         상한을 대조할 수 없는 대상은 지우지 않습니다"
                    ),
                    format!(
                        "'{target}' is neither an absolute path nor a registry value nor a task \
                         registration path; a target whose ceiling cannot be checked is not deleted"
                    ),
                ),
            })
        }
        Shape::Path => {}
    }

    // **고정 자리에서 오는 subject 는 `scan_roots` 가 상한이 아니다** (설계-09
    // P12 마감).
    //
    // 위 문단이 레지스트리 값과 예약 작업을 두고 말한 그 원칙이다 — 그 대상들의
    // 상한은 선언된 `subjects` 이고, 수집기가 선언되지 않은 subject 를 열거하지
    // 않으므로 계획에 들어와 있다는 것 자체가 상한 안에서 관측됐다는 뜻이다.
    //
    // Windows 에서는 그 대상이 레지스트리 값·등록 경로라 위 `match` 에서 이미
    // 빠져나갔다. **Linux 에서는 같은 것이 파일 경로**라 여기까지 온다 —
    // systemd 유닛 · cron 파일 · XDG autostart 항목. 모양이 다르다고 상한이
    // 달라지면 같은 subject 가 플랫폼마다 다른 규칙을 받는다.
    //
    // 모양 검사는 위에서 이미 끝났다. **모르는 모양은 여전히 막힌다** — 여기서
    // 비켜 가는 것은 `scan_roots` 대조 하나뿐이고, 보호 목록 대조와 `because`
    // 검사는 그대로 지난다.
    //
    // **대신 그 자리인지를 본다.** "계획에 들어와 있다" 는 것은 우리가 세운 계획에서만 관측의 증거다 — `apply --plan` 은
    // 남이 만든 계획도 받으므로, 상한을 비켜 간 동작이 아무 파일이나 가리킬 수 있으면 상한이 없는 것과 같다. 수집기가
    // 읽는 자리의 표(`remedy_sdk::places`)를 그대로 댄다.
    if collected_from_a_fixed_place(a.op) {
        if remedy_sdk::places::is_fixed_place(a.op, target, platform) {
            return None;
        }
        let op = a.op.info().id;
        return Some(Violation {
            gate: "G6",
            seq: Some(a.seq),
            message: ko_en(
                format!(
                    "'{target}' 은 이 동작({op})이 다루는 자리가 아닙니다. 자동 실행 · 서비스 · hosts 처럼 자리가 \
                     정해진 동작은 그 자리에서만 합니다"
                ),
                format!(
                    "'{target}' is not a place this action ({op}) works on; an action tied to a fixed place, \
                     such as autostart entries, services or the hosts file, runs only there"
                ),
            ),
        });
    }
    // 상한을 모르면 아무것도 허용하지 않는다. "상한이 없다" 가 아니라
    // "알 수 없다" 이고, 알 수 없으면 막는 편이 옳다. 상한을 세우지 못한
    // 실행 전 다시 검사(`None`)도 같다 — 1.36.0 까지는 `None` 이면 이 대조를
    // 건너뛰어, `--plugin` 없는 `apply --plan` · `resume` 이 상한 밖 대상을 지웠다.
    let roots = roots.unwrap_or_default();
    let inside = roots
        .iter()
        .any(|r| normalize::is_within(target, r, platform));
    if inside {
        return None;
    }
    Some(Violation {
        gate: "G6",
        seq: Some(a.seq),
        message: if roots.is_empty() {
            ko_en(
                format!("'{target}' — 이 평가의 읽기 상한(scan_roots)을 알 수 없습니다. 상한을 모르면 아무것도 지울 수 없습니다"),
                format!("'{target}' — this evaluation's read ceiling (scan_roots) is unknown; without it nothing can be deleted"),
            )
        } else {
            let roots = roots.join(" · ");
            ko_en(
                format!("'{target}' 이 읽기 상한 밖입니다. 선언된 상한: {roots}"),
                format!("'{target}' is outside the read ceiling. Declared: {roots}"),
            )
        },
    })
}

/// **G6 — 보호 경로 불가침.**
///
/// 규칙은 두 겹이다(설계-03 §3). 보호 디렉터리 **자체**에 대한 재귀 삭제는 항상
/// 거부하고, 하위의 **개별 파일**은 조건부로 허용한다. 하나로 뭉뚱그리면 첫
/// 플러그인부터 못 쓰거나 OS 파괴 경로가 열린다.
fn check_protected(a: &Action, protected: &Protected) -> Option<Violation> {
    let target = a.target.as_deref()?;

    // 대상이 보호 디렉터리를 **품고 있는** 경우. 대상 자체가 목록에 없어도
    // 통째로 지우면 그 안의 보호 디렉터리가 함께 사라진다.
    if Limits::is_recursive(a.op) {
        if let Some(held) = protected.contains_protected(target) {
            return Some(Violation {
                gate: "G6",
                seq: Some(a.seq),
                message: ko_en(
                    format!("'{target}' 을 통째로 지우면 보호 디렉터리 '{held}' 가 함께 사라집니다"),
                    format!("deleting '{target}' wholesale would take the protected directory '{held}' with it"),
                ),
            });
        }
    }
    let p = protected.check(target)?;

    let recursive = Limits::is_recursive(a.op);
    match (&p, recursive) {
        // 보호 디렉터리 자체 · 루트 · 홈은 무엇으로도 건드릴 수 없다.
        (Protection::ProtectedDirectory(_) | Protection::Root | Protection::UserHome, _) => {
            Some(Violation {
                gate: "G6",
                seq: Some(a.seq),
                message: ko_en(
                    format!("'{target}' 은 {p} 입니다. 코어 내장 보호 목록은 플러그인이 뒤집을 수 없습니다"),
                    format!("'{target}' is {p}. A plugin cannot override the core's built-in protected list"),
                ),
            })
        }
        // 보호 디렉터리 하위를 통째로 지우는 것도 금지다.
        (Protection::InsideProtectedDirectory(_), true) => Some(Violation {
            gate: "G6",
            seq: Some(a.seq),
            message: ko_en(
                format!(
                    "'{target}' 은 {p} 입니다. 재귀 삭제는 보호 디렉터리 하위에서도 거부됩니다 \
                     — 개별 파일 삭제만 조건부로 허용됩니다"
                ),
                format!(
                    "'{target}' is {p}. Recursive deletion is refused below a protected directory \
                     too — only individual files may be deleted, and only conditionally"
                ),
            ),
        }),
        // 하위 개별 파일: 조건부 허용. 조건은 "신뢰 서명 없음 + 증거 링크 존재"
        // 다(설계-03 §3 1층).
        //
        // **두 조건 다 다른 곳이 강제한다.** 증거 링크는 G7 이, 신뢰 서명은
        // P10-B 가 세운 2층이 본다 — `derive.rs` 의 `layer2_holds` 가 서명된
        // 대상을 애초에 Action 으로 만들지 않는다. 여기서 다시 보면 같은 판정이
        // 두 곳에 생기고, 그 둘이 갈라지는 날 어느 쪽이 참인지 알 수 없게 된다.
        (Protection::InsideProtectedDirectory(_), false) => None,
    }
}

/// 재귀 삭제 추가 가드 (설계-03 §4).
///
/// 2번이 핵심이다 — capture 해석이 어긋나 대상이 엉뚱한 상위 경로로 잡혀도,
/// 그 안에 악성 판정 파일이 없으면 계획이 만들어지지 않는다.
/// **G6 — 임계 프로세스.** 종료하면 즉시 시스템이 멈추는 것은 겨눌 수 없다.
///
/// PID 는 계획에 들어갈 자리가 없다(설계-03 §1) — 대상은 술어로 고정된다. 그래서
/// 계획 시점에 볼 수 있는 것은 **술어가 지목하는 이미지 경로**이고, 그것이 임계
/// 프로세스를 가리키면 여기서 막는다.
///
/// 실행 시점의 PID 검사(`PROTECTED_PIDS`)는 술어가 실제로 무엇을 지목했는지
/// 알게 되는 P8 의 몫이다. 둘은 서로를 대체하지 않는다 — 여기서 막으면 사람이
/// 승인 화면에서 보기 전에 걸리고, 거기서 막으면 술어가 예상 밖의 것을 지목한
/// 경우가 걸린다.
fn check_protected_process(a: &Action, protected: &Protected) -> Vec<Violation> {
    if a.op != Op::ProcessKill {
        return Vec::new();
    }
    let mut out = Vec::new();
    let Some(m) = &a.r#match else {
        // 술어가 없으면 무엇을 죽일지 계획이 말하지 않은 것이다.
        out.push(Violation {
            gate: "G6",
            seq: Some(a.seq),
            message: ko_en(
                "process.kill 에 대상 술어가 없습니다. 무엇을 종료할지 계획이 말하지 않으면 \
                 승인할 수도 감사할 수도 없습니다"
                    .into(),
                "process.kill has no target predicate. If the plan does not say what to terminate, \
                 it can be neither approved nor audited"
                    .into(),
            ),
        });
        return out;
    };

    if let Some(image) = m.get("image_path").and_then(|v| v.as_str()) {
        if protected.is_critical_process(image, None) {
            out.push(Violation {
                gate: "G6",
                seq: Some(a.seq),
                message: ko_en(
                    format!(
                        "'{image}' 은 종료하면 즉시 시스템이 멈추는 프로세스입니다. \
                         악성코드가 같은 이름을 쓰더라도 이 경로는 겨눌 수 없습니다"
                    ),
                    format!(
                        "'{image}' halts the system the moment it is terminated. Even if malware \
                         reuses the name, this path cannot be targeted"
                    ),
                ),
            });
        }
    }
    out
}

/// 재귀 삭제 조건 1 · 2 — **증거가 있어야** 확인된다. 그래서 계획 단계에만 있다(조건 5 는
/// [`check_not_a_scan_root`]).
fn check_recursive_evidence(a: &Action, cx: &Context) -> Vec<Violation> {
    if !Limits::is_recursive(a.op) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let target = a.target.as_deref().unwrap_or_default();

    // 1. 대상이 **증거에서 추출된 capture** 여야 한다. 리터럴 경로 금지.
    if !cx.derived_paths.iter().any(|d| d == target) {
        out.push(Violation {
            gate: "G6",
            seq: Some(a.seq),
            message: ko_en(
                format!(
                    "'{target}' 은 증거에서 파생된 경로가 아닙니다. 재귀 삭제 대상은 capture 에서만 올 수 있습니다 \
                     — 리터럴 경로나 설정값에서 온 경로는 거부됩니다"
                ),
                format!(
                    "'{target}' is not a path derived from evidence. A recursive-delete target may \
                     only come from a capture — literal paths and configured paths are refused"
                ),
            ),
        });
    }

    // 2. **그 디렉터리 안에서** 악성으로 판정된 것이 최소 1개 (설계-03 §4).
    //
    // `because` 가 비어 있지 않다는 것만으로는 부족하다. 근거가 엉뚱한 곳을
    // 가리켜도 통과하기 때문이다 — `C:\Users\a\문서` 를 지우면서 근거로
    // `C:\Temp\evil.exe` 를 대는 계획이 그렇게 만들어질 수 있다.
    if a.because.is_empty() {
        out.push(Violation {
            gate: "G6",
            seq: Some(a.seq),
            message: ko_en(
                "재귀 삭제는 그 안에서 악성으로 판정된 대상을 가리키는 guard 증거를 요구합니다".into(),
                "a recursive delete requires guard evidence pointing at something judged malicious \
                 inside it"
                    .into(),
            ),
        });
    } else {
        let known: Vec<&String> = a
            .because
            .iter()
            .filter_map(|id| cx.evidence_path.get(id))
            .collect();
        if known.is_empty() {
            // 근거의 경로를 하나도 모르면 **조건을 확인하지 못한 것**이다.
            // 확인하지 못한 것을 통과로 읽으면 가드가 없는 것과 같다.
            out.push(Violation {
                gate: "G6",
                seq: Some(a.seq),
                message: ko_en(
                    format!(
                        "재귀 삭제 '{target}' 의 근거 {:?} 가 어느 경로를 가리키는지 알 수 없다. \
                         그 안에서 악성으로 판정된 것이 있는지 확인할 수 없으면 지우지 않습니다",
                        a.because
                    ),
                    format!(
                        "cannot tell which path the evidence {:?} for the recursive delete of \
                         '{target}' points at; without that check nothing is deleted",
                        a.because
                    ),
                ),
            });
        } else if !known
            .iter()
            .any(|p| normalize::is_within(p, target, cx.platform))
        {
            out.push(Violation {
                gate: "G6",
                seq: Some(a.seq),
                message: {
                    let list = known
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(" · ");
                    ko_en(
                        format!(
                            "재귀 삭제 '{target}' 의 근거가 전부 그 바깥을 가리킵니다: {list}. \
                             디렉터리를 통째로 지우려면 **그 안에서** 악성으로 판정된 것이 \
                             최소 하나 있어야 합니다 (설계-03 §4)"
                        ),
                        format!(
                            "every piece of evidence for the recursive delete of '{target}' points \
                             outside it: {list}. Deleting a directory wholesale needs at least one \
                             thing judged malicious **inside** it (design-03 §4)"
                        ),
                    )
                },
            });
        }
    }
    out
}

/// 재귀 삭제 조건 5 — 대상이 **`scan_roots` 상한 자체**면 거부 (설계-03 §4).
///
/// 조건 2 는 "그 안에 악성 판정이 있는가" 만 본다. **상위 경로 안에 악성
/// 파일이 있으면 통과한다** — capture 가 한 단계 얕게 뽑히면 상한 전체가
/// 대상이 되고 조건 2 는 그것을 막지 못한다.
///
/// 실측(P11 r2): 첫 플러그인이 `args` 에서 `…\Programs\loader.js` 를 뽑아
/// `dirname` 이 `%LOCALAPPDATA%\Programs` 가 됐고, 그 폴더 전체가 재귀 삭제
/// 대상이 됐다. **사용자가 설치한 정상 프로그램이 전부 거기 있다.**
///
/// 상한과 같아졌다는 것은 capture 가 예상대로 풀리지 않았다는 신호다.
/// 상한 전체를 지우는 것이 어떤 룰의 의도일 수는 없다.
fn check_not_a_scan_root(a: &Action, roots: &[String], platform: Platform) -> Option<Violation> {
    if !Limits::is_recursive(a.op) {
        return None;
    }
    let target = a.target.as_deref().unwrap_or_default();
    if roots
        .iter()
        .any(|r| normalize::boundary_key(r, platform) == normalize::boundary_key(target, platform))
    {
        return Some(Violation {
            gate: "G6",
            seq: Some(a.seq),
            message: ko_en(
                format!(
                    "재귀 삭제 대상 '{target}' 이 scan_roots 상한 자체입니다 — capture 가 한 단계 얕게 \
                     풀렸을 때 생기는 모양이고, 그 아래에는 대개 사용자가 설치한 것들이 있습니다 \
                     (설계-03 §4 조건 5)"
                ),
                format!(
                    "the recursive-delete target '{target}' is the scan_roots ceiling itself — this \
                     is what a capture resolved one level too shallow looks like, and what sits \
                     below it is usually what the user installed (design-03 §4, condition 5)"
                ),
            ),
        });
    }
    None
}

/// **G5 — 계획에 적힌 동작별 상한.** 프로세스 종료의 대상 수와 재귀 삭제의 하위 항목 수 · 깊이는
/// 실행 시점에야 알 수 있어, 계획에 상한을 적어 두고 실행기가 그 값으로 판정한다(`plan_with` 가
/// 이 실행의 상한을 그대로 적는다). 그래서 그 칸은 **있어야 하고, 이 실행의 상한 안이어야 한다.**
///
/// `registry.delete_key` 는 적는 칸이 없다 — 계획기가 적지 않고 실행기도 읽지 않는다.
fn check_stamped(a: &Action, l: &Limits) -> Vec<Violation> {
    let fields: Vec<(Option<u32>, u32, &str, &str)> = match a.op {
        Op::ProcessKill => vec![(a.max_targets, l.kill_targets, "대상 수", "target count")],
        Op::DirDeleteRecursive => vec![
            (
                a.max_children,
                l.recursive_children,
                "하위 항목 수",
                "child count",
            ),
            (a.max_depth, l.recursive_depth, "깊이", "depth"),
        ],
        _ => Vec::new(),
    };
    let op = a.op.id();
    let mut out = Vec::new();
    for (written, max, ko, en) in fields {
        let message = match written {
            Some(n) if n <= max => continue,
            Some(n) => ko_en(
                format!("'{op}' 에 적힌 {ko} 상한({n})이 이 기계의 상한({max})을 넘습니다"),
                format!("the {en} ceiling {n} written on '{op}' exceeds this machine's limit {max}"),
            ),
            None => ko_en(
                format!(
                    "'{op}' 에 {ko} 상한이 적혀 있지 않습니다. 상한이 없는 동작은 수행하지 않습니다 \
                     (이 기계의 상한 {max})"
                ),
                format!(
                    "'{op}' has no {en} ceiling written on it; an action without a ceiling is not \
                     carried out (this machine's limit is {max})"
                ),
            ),
        };
        out.push(Violation {
            gate: "G5",
            seq: Some(a.seq),
            message,
        });
    }
    out
}

/// **G5 — 폭주 차단.** 무인 모드는 프롬프트 없이 중단한다 (fail-closed).
fn check_totals(actions: &[Action], l: &Limits) -> Vec<Violation> {
    let mut out = Vec::new();

    // 동일 해시 반복 항목은 **별도 상한**을 받는다. 랜섬노트처럼 판정 근거가 한
    // 번만 필요했던 대상은 위험이 개수에 비례하지 않는다 (설계-03 §4).
    // 두 상한은 독립적으로 걸린다 — 서로 다른 파일 1001개는 여전히 중단된다.
    // **무엇이 파일을 없애는가는 `Limits` 가 안다.** 여기서 Op 목록을 다시
    // 적으면 둘이 어긋나고, 실제로 어긋나 있었다 — 격리가 빠져 이 상한 셋이
    // 어떤 계획에도 걸리지 않았다 (실측 2026-09-08).
    let deletes: Vec<&Action> = actions
        .iter()
        .filter(|a| Limits::removes_a_file(a.op))
        .collect();

    let mut by_hash: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for a in &deletes {
        if let Some(h) = a.sha256.as_deref() {
            *by_hash.entry(h).or_insert(0) += 1;
        }
    }
    let repeated: usize = by_hash.values().filter(|c| **c > 1).sum();
    let distinct = deletes.len() - repeated;

    if distinct > l.total_files as usize {
        out.push(Violation {
            gate: "G5",
            seq: None,
            message: ko_en(
                format!(
                    "서로 다른 파일 {distinct}개를 지우려 합니다. 상한은 {}개입니다",
                    l.total_files
                ),
                format!(
                    "{distinct} distinct files would be deleted; the limit is {}",
                    l.total_files
                ),
            ),
        });
    }
    if repeated > l.same_hash_items as usize {
        out.push(Violation {
            gate: "G5",
            seq: None,
            message: ko_en(
                format!(
                    "동일 해시 반복 항목 {repeated}개. 상한은 {}개입니다",
                    l.same_hash_items
                ),
                format!(
                    "{repeated} items repeat the same hash; the limit is {}",
                    l.same_hash_items
                ),
            ),
        });
    }

    let bytes: u64 = deletes.iter().filter_map(|a| a.size).sum();
    if bytes > l.total_bytes {
        out.push(Violation {
            gate: "G5",
            seq: None,
            message: ko_en(
                format!(
                    "총 {bytes} 바이트를 지우려 합니다. 상한은 {} 바이트입니다",
                    l.total_bytes
                ),
                format!(
                    "{bytes} bytes would be deleted in total; the limit is {}",
                    l.total_bytes
                ),
            ),
        });
    }

    // 서로 다른 최상위 디렉터리 수 — 확산 탐지용이다. 감염이 한 폴더에 머물지
    // 않고 퍼졌다면 룰이 과광범위할 가능성이 먼저다.
    // Windows 의 경로 · 레지스트리는 대소문자를 가리지 않는다 — `SOFTWARE` 와 `Software` 는 한 곳이다. 화면에는 적힌 그대로 낸다.
    let tops: std::collections::BTreeMap<String, String> = actions
        .iter()
        .filter_map(|a| a.target.as_deref())
        .filter_map(top_dir)
        .map(|t| match t.starts_with('/') {
            true => (t.clone(), t),
            false => (t.to_ascii_lowercase(), t),
        })
        .collect();
    let n = tops.len();
    if n > l.distinct_top_dirs as usize {
        out.push(Violation {
            gate: "G5",
            seq: None,
            message: {
                let list = tops.into_values().collect::<Vec<_>>().join(" · ");
                ko_en(
                    format!(
                        "서로 다른 최상위 디렉터리 {n}개에 걸쳐 있습니다. 상한은 {}개입니다 ({list})",
                        l.distinct_top_dirs
                    ),
                    format!(
                        "it spans {n} distinct top-level directories; the limit is {} ({list})",
                        l.distinct_top_dirs
                    ),
                )
            },
        });
    }
    out
}

/// 증거 그룹 수 상한. **룰 과광범위 탐지용**이다.
fn check_groups(cx: &Context) -> Option<Violation> {
    if cx.group_count <= cx.limits.evidence_groups as usize {
        return None;
    }
    Some(Violation {
        gate: "G5",
        seq: None,
        message: ko_en(
            format!(
                "증거 그룹이 {}개입니다. 상한은 {}개 — 이 정도면 룰이 과광범위할 가능성이 먼저입니다",
                cx.group_count, cx.limits.evidence_groups
            ),
            format!(
                "there are {} evidence groups; the limit is {} — at this point an over-broad rule \
                 is the likelier explanation",
                cx.group_count, cx.limits.evidence_groups
            ),
        ),
    })
}

/// `C:\a\b\c` -> `C:\a`, `/a/b/c` -> `/a`. 최상위 디렉터리를 뽑는다.
///
/// **다른 사용자의 레지스트리 자리는 `HKCU` 의 그 자리와 한 곳으로 센다**(코어 1.40.0) — `HKU\<사람 SID>\SOFTWARE\…` 는
/// `HKCU\SOFTWARE` 다. 사용자 폴더는 몇이든 `C:\Users` 한 곳인데 레지스트리만 사용자 수만큼 늘어, 세 사람이 함께 감염된
/// PC 의 치료가 상한(5)에 걸려 아무것도 하지 않고 끝났다(2026-12-25 실측 · EvilAI). 이 셈이 재는 것은 룰이 **몇 종류의
/// 자리로** 퍼졌는가이고, 사용자 수가 아니다. 시스템 계정의 하이브(`HKU\S-1-5-18`)는 전처럼 따로 센다.
fn top_dir(path: &str) -> Option<String> {
    let unix = path.starts_with('/');
    let mut parts: Vec<&str> = path.split(['\\', '/']).filter(|s| !s.is_empty()).collect();
    if let [hive, sid, _, ..] = parts[..] {
        let users = hive.eq_ignore_ascii_case("HKU") || hive.eq_ignore_ascii_case("HKEY_USERS");
        if !unix && users && remedy_sdk::sid::is_person_sid(sid) {
            parts.splice(..2, ["HKCU"]);
        }
    }
    match parts.len() {
        0 => None,
        1 => Some(parts[0].to_string()),
        _ if unix => Some(format!("/{}", parts[0])),
        _ => Some(format!("{}\\{}", parts[0], parts[1])),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use remedy_sdk::catalog::{Platform, Risk};

    /// `check` 를 부르되 **사유가 지금 언어로 나오는지** 함께 본다.
    ///
    /// # 왜 캡처가 아니라 여기인가 (2026-09-16)
    ///
    /// 가드 사유는 종료 코드 5 로 **고객에게 간다.** 그런데 이 파일의 열여덟
    /// 줄 중 콘솔 캡처가 밟는 것은 `G5` 하나뿐이다 — 나머지는 캡처가 일으키지
    /// 않는 상황에서만 나온다(보호 경로 · 재귀 삭제 · 임계 프로세스 …).
    /// **캡처를 넓히는 것은 답이 아니다**: 그 상황을 전부 만들려면 캡처가
    /// 가드 시험이 되고, 그러면 평소 화면이 기준선에서 밀려난다.
    ///
    /// 그 상황을 만드는 것은 **이미 아래 시험들이다.** 그래서 캡처 대신 여기서
    /// 본다. 라이브러리 시험은 언어를 정하지 않아 영어로 돌므로
    /// (`i18n::current` 의 기본값), 사유에 한글이 남아 있으면 그 사유는 한
    /// 언어뿐이라는 뜻이다.
    ///
    /// **이름을 `check` 그대로 둔 것**은 아래 스물넷을 고치지 않기 위해서다.
    /// 로컬 정의가 `use super::*` 로 들어온 이름을 가린다 — 새 시험을 쓰는
    /// 사람도 그냥 `check` 를 부르면 이 검사를 함께 받는다.
    ///
    /// **계획 단계를 지난 입력은 실행 단계 다시 검사도 지나는지** 함께 본다 — 두 단계가 같은
    /// 동작별 검사를 쓰는 한 늘 참이고, 누가 한쪽에만 검사를 더하면 여기서 걸린다. 계획이 적은
    /// 해시 · 크기 칸은 다시 검사가 세지 않으므로(계획기는 그 칸을 채우지 않는다) 그 칸이 빈
    /// 입력만 견준다.
    fn check(actions: &[Action], cx: &Context) -> Vec<Violation> {
        let v = super::check(actions, cx);
        no_hangul(&v);
        if v.is_empty()
            && actions
                .iter()
                .all(|a| a.sha256.is_none() && a.size.is_none())
        {
            let again = recheck(actions, &cx.shared());
            assert!(
                again.is_empty(),
                "계획 단계를 지난 입력이 실행 단계 다시 검사에 걸렸다: {again:?}"
            );
        }
        v
    }

    /// `recheck` 도 같은 감싸개를 지난다 — 그 사유도 종료 코드 5 로 고객에게 간다.
    fn recheck(actions: &[Action], cx: &Recheck) -> Vec<Violation> {
        let v = super::recheck(actions, cx);
        no_hangul(&v);
        v
    }

    fn no_hangul(v: &[Violation]) {
        for x in v {
            assert!(
                !x.message.chars().any(|c| ('가'..='힣').contains(&c)),
                "가드 사유가 영어 회차에서 한글로 나온다 ({}): {}",
                x.gate,
                x.message
            );
        }
    }

    fn protected() -> Protected {
        Protected::new(Platform::Windows, |s| {
            s.replace("%SystemRoot%", "C:\\Windows")
                .replace("%ProgramFiles(x86)%", "C:\\Program Files (x86)")
                .replace("%ProgramFiles%", "C:\\Program Files")
                .replace("%ProgramData%", "C:\\ProgramData")
        })
    }

    /// 계획기가 만든 모양 그대로 — 실행 시점에야 정해지는 수의 상한은 `plan_with` 처럼 기본
    /// 상한으로 적는다.
    fn action(seq: u32, op: Op, target: &str) -> Action {
        let l = Limits::default();
        Action {
            seq,
            op,
            target: Some(target.to_string()),
            r#match: None,
            max_targets: (op == Op::ProcessKill).then_some(l.kill_targets),
            max_children: (op == Op::DirDeleteRecursive).then_some(l.recursive_children),
            max_depth: (op == Op::DirDeleteRecursive).then_some(l.recursive_depth),
            max_retries: None,
            include_descendants: None,
            strip: None,
            sha256: None,
            size: None,
            because: vec!["rule#0".into()],
            backup: None,
            reversible: true,
            risk: Risk::Medium,
            user_impact: None,
        }
    }

    struct Fixture {
        limits: Limits,
        protected: Protected,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                limits: Limits::default(),
                protected: protected(),
            }
        }
        /// 이 시험들의 읽기 상한. 각 시험이 **자기 관심사 하나만** 보도록
        /// 넉넉히 연다 — 상한 자체는 따로 시험한다.
        fn cx(&self, derived: &[&str], groups: usize) -> Context<'_> {
            self.cx_roots(
                derived,
                groups,
                &[
                    r"C:\remedy-lab",
                    r"C:\Windows",
                    r"C:\a",
                    r"C:\dir0",
                    r"C:\dir1",
                    r"C:\dir2",
                ],
            )
        }

        fn cx_roots(&self, derived: &[&str], groups: usize, roots: &[&str]) -> Context<'_> {
            Context {
                limits: &self.limits,
                protected: &self.protected,
                group_count: groups,
                // 기본 근거는 **첫 파생 경로 안**을 가리킨다. 재귀 삭제의 guard
                // 조건을 보는 시험이 아니면 여기서 걸리지 않아야 한다.
                evidence_path: BTreeMap::from([(
                    "rule#0".to_string(),
                    format!("{}\\payload.exe", derived.first().unwrap_or(&r"C:\a")),
                )]),
                derived_paths: derived.iter().map(|s| s.to_string()).collect(),
                scan_roots: roots.iter().map(|s| s.to_string()).collect(),
                platform: Platform::Windows,
            }
        }
    }

    #[test]
    fn empty_plan_passes() {
        // P2 의 계획이 이 모양이다. 가드가 빈 계획을 막으면 아무것도 못 한다.
        let f = Fixture::new();
        assert!(check(&[], &f.cx(&[], 0)).is_empty());
    }

    #[test]
    fn a_target_outside_the_read_ceiling_is_refused() {
        // **읽기 상한 밖은 지울 수도 없다.** 파생 경로는 공격자가 값에 영향을
        // 줄 수 있으므로, 그것이 상한을 넘게 만들 수 있다면 그것은 상한이 아니다.
        let f = Fixture::new();
        let a = action(1, Op::FileDelete, r"C:\Users\alice\Desktop\x.js");
        let v = check(&[a], &f.cx_roots(&[], 1, &[r"C:\remedy-lab"]));
        assert!(
            v.iter().any(|x| x.message.contains(remedy_sdk::i18n::t(
                "읽기 상한 밖",
                "outside the read ceiling"
            ))),
            "{v:?}"
        );
    }

    #[test]
    fn an_unknown_ceiling_allows_nothing() {
        // 상한을 모르는 것은 "상한이 없다" 가 아니다. 모르면 막는다.
        let f = Fixture::new();
        let a = action(1, Op::FileDelete, r"C:\remedy-lab\x\evil.js");
        let v = check(&[a], &f.cx_roots(&[], 1, &[]));
        assert!(
            v.iter().any(|x| x
                .message
                .contains(remedy_sdk::i18n::t("알 수 없습니다", "is unknown"))),
            "{v:?}"
        );
    }

    #[test]
    fn a_target_inside_the_ceiling_passes() {
        let f = Fixture::new();
        let a = action(1, Op::FileDelete, r"C:\remedy-lab\x\evil.js");
        let v = check(&[a], &f.cx_roots(&[], 1, &[r"C:\remedy-lab"]));
        assert!(v.is_empty(), "{v:?}");
    }

    #[test]
    fn a_sibling_prefix_does_not_satisfy_the_ceiling() {
        // `C:\remedy-lab-evil` 은 `C:\remedy-lab` 안이 아니다. 단순 접두
        // 비교였다면 통과한다.
        let f = Fixture::new();
        let a = action(1, Op::FileDelete, r"C:\remedy-lab-evil\x.js");
        let v = check(&[a], &f.cx_roots(&[], 1, &[r"C:\remedy-lab"]));
        assert!(
            v.iter().any(|x| x.message.contains(remedy_sdk::i18n::t(
                "읽기 상한 밖",
                "outside the read ceiling"
            ))),
            "{v:?}"
        );
    }

    /// 글롭 뿌리(`…\Temp\*.js`)는 그 폴더의 맞는 파일만 상한에 들인다 — **폴더 자체는
    /// 밖이다.** 보도의 EvilAI 는 페이로드를 `TEMP` 바로 아래에 두는데, 그 파일은
    /// 지울 수 있어도 `TEMP` 를 통째로 지우는 계획은 서지 않는다.
    #[test]
    fn a_glob_root_lets_its_files_go_but_never_its_folder() {
        let f = Fixture::new();
        let roots = [r"C:\Users\a\AppData\Local\Temp\*.js"];
        let file = action(
            1,
            Op::FileDelete,
            r"C:\Users\a\AppData\Local\Temp\0b3cor.js",
        );
        assert!(check(&[file], &f.cx_roots(&[], 1, &roots)).is_empty());

        let dir = action(1, Op::DirDeleteRecursive, r"C:\Users\a\AppData\Local\Temp");
        let v = check(&[dir], &f.cx_roots(&[], 1, &roots));
        assert!(
            v.iter().any(|x| x.message.contains(remedy_sdk::i18n::t(
                "읽기 상한 밖",
                "outside the read ceiling"
            ))),
            "{v:?}"
        );
    }

    /// 폴더 칸이 **드라이브 뿌리**인 글롭 뿌리(`E:\*.lnk`)도 그 바로 아래의 맞는 파일을 상한에 들인다. 정규화한
    /// 폴더(`e:\`)를 레코드의 부모(`e:`)와 그대로 견주던 동안에는 맞은 파일의 치료를 늘 상한 밖으로 막았다.
    #[test]
    fn a_glob_root_on_a_drive_root_lets_the_files_right_under_it_go() {
        let f = Fixture::new();
        let file = action(1, Op::FileDelete, r"E:\x.lnk");
        let v = check(&[file], &f.cx_roots(&[], 1, &[r"E:\*.lnk"]));
        assert!(v.is_empty(), "{v:?}");

        let deeper = action(1, Op::FileDelete, r"E:\sub\x.lnk");
        assert!(!check(&[deeper], &f.cx_roots(&[], 1, &[r"E:\*.lnk"])).is_empty());
    }

    #[test]
    fn g7_action_without_evidence_is_refused() {
        let f = Fixture::new();
        let mut a = action(1, Op::FileDelete, "C:\\remedy-lab\\x\\evil.js");
        a.because.clear();
        let v = check(&[a], &f.cx(&[], 1));
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!(v[0].gate, "G7");
        assert!(
            v[0].message.contains("file.delete"),
            "무엇을 막았는지 말해야 한다"
        );
    }

    #[test]
    fn g6_protected_directory_itself_is_refused_for_any_op() {
        let f = Fixture::new();
        for op in [Op::FileDelete, Op::DirDeleteRecursive] {
            let v = check(&[action(1, op, "C:\\Windows\\System32")], &f.cx(&[], 1));
            assert!(
                v.iter().any(|x| x.gate == "G6"),
                "{op:?} 가 통과했다: {v:?}"
            );
        }
    }

    #[test]
    fn g6_individual_file_inside_protected_dir_is_allowed() {
        // **이것이 통과해야 첫 플러그인이 동작한다.** 악성코드는 실제로
        // System32 에 드롭되고, EvilAI 탐지 조건에도 그 경로가 들어간다.
        let f = Fixture::new();
        let v = check(
            &[action(1, Op::FileDelete, "C:\\Windows\\System32\\evil.dll")],
            &f.cx(&[], 1),
        );
        assert!(
            v.is_empty(),
            "보호 디렉터리 하위 개별 파일은 허용된다: {v:?}"
        );
    }

    #[test]
    fn g6_recursive_delete_inside_protected_dir_is_refused() {
        let f = Fixture::new();
        let target = "C:\\Windows\\System32\\evil";
        let v = check(
            &[action(1, Op::DirDeleteRecursive, target)],
            &f.cx(&[target], 1),
        );
        assert!(v.iter().any(|x| x.gate == "G6"), "{v:?}");
    }

    #[test]
    fn recursive_delete_requires_a_derived_path() {
        // capture 가 아닌 리터럴 경로로 재귀 삭제를 걸 수 없다. 이것이 없으면
        // 플러그인이 임의 디렉터리를 통째로 지울 수 있다.
        let f = Fixture::new();
        let target = "C:\\remedy-lab\\fixtures\\app-1";

        let refused = check(&[action(1, Op::DirDeleteRecursive, target)], &f.cx(&[], 1));
        assert!(
            refused
                .iter()
                .any(|x| x.message.contains(remedy_sdk::i18n::t(
                    "파생된 경로가 아니다",
                    "not a path derived from evidence"
                ))),
            "{refused:?}"
        );

        let allowed = check(
            &[action(1, Op::DirDeleteRecursive, target)],
            &f.cx(&[target], 1),
        );
        assert!(
            allowed.is_empty(),
            "capture 에서 온 경로는 통과한다: {allowed:?}"
        );
    }

    #[test]
    fn registry_key_delete_gets_the_recursive_guard() {
        let f = Fixture::new();
        let key = "HKLM\\SOFTWARE\\Evil";
        let v = check(&[action(1, Op::RegistryDeleteKey, key)], &f.cx(&[], 1));
        assert!(
            v.iter().any(|x| x.message.contains(remedy_sdk::i18n::t(
                "파생된 경로가 아니다",
                "not a path derived from evidence"
            ))),
            "레지스트리 키 삭제도 하위 트리 전체를 지운다: {v:?}"
        );
    }

    #[test]
    fn registry_key_delete_needs_evidence_inside_the_key() {
        // 설계-09 P8 검증 목록이 이 Op 을 이름으로 든다. `dir.delete_recursive`
        // 가 P10 으로 옮겨간 뒤에도 **같은 가드가 P8 에서 계속 돈다** — 두
        // Op 이 `Limits::is_recursive` 를 공유하기 때문이다.
        let f = Fixture::new();
        let key = r"HKLM\SOFTWARE\Evil";
        let mut a = action(1, Op::RegistryDeleteKey, key);
        a.because.clear();
        let v = check(&[a], &f.cx(&[key], 1));
        assert!(
            v.iter().any(|x| x.message.contains("guard")),
            "근거 없는 키 삭제가 통과했다: {v:?}"
        );
    }

    /// 근거가 **그 디렉터리 안**을 가리켜야 한다 (설계-03 §4).
    ///
    /// `because` 가 비어 있지 않다는 것만 보면, `C:\Users\a\문서` 를 지우면서
    /// 근거로 `C:\Temp\evil.exe` 를 대는 계획이 통과한다.
    fn recursive_with_evidence_at(dir: &str, evidence: &str) -> Vec<Violation> {
        let f = Fixture::new();
        let mut cx = f.cx(&[dir], 1);
        cx.evidence_path = BTreeMap::from([("rule#0".to_string(), evidence.to_string())]);
        check(&[action(1, Op::DirDeleteRecursive, dir)], &cx)
    }

    #[test]
    fn recursive_delete_of_a_scan_root_itself_is_refused() {
        // **조건 2 는 이것을 막지 못한다.** 상한 안에 악성 판정 파일이 있으면
        // 통과하기 때문이다 — capture 가 한 단계 얕게 풀리면 상한 전체가
        // 대상이 되고, 그 아래에는 대개 사용자가 설치한 것들이 있다.
        //
        // 실측(P11 r2): 첫 플러그인이 `…\Programs\loader.js` 에서 dirname 을
        // 뽑아 `%LOCALAPPDATA%\Programs` 전체를 겨눴다.
        let f = Fixture::new();
        let root = r"C:\a";
        let mut cx = f.cx(&[root], 1);
        cx.evidence_path = BTreeMap::from([("rule#0".to_string(), r"C:\a\evil.js".to_string())]);
        let v = check(&[action(1, Op::DirDeleteRecursive, root)], &cx);
        assert!(
            v.iter().any(|x| x.message.contains(remedy_sdk::i18n::t(
                "scan_roots 상한 자체",
                "the scan_roots ceiling itself"
            ))),
            "상한 자체를 지우는 계획이 통과했다: {v:?}"
        );
    }

    #[test]
    fn recursive_delete_one_level_below_a_scan_root_passes() {
        // **한 단계 아래는 정상이다.** 이 검사가 거기까지 번지면 재귀 삭제가
        // 사실상 불가능해진다.
        let v = recursive_with_evidence_at(r"C:\a\evil", r"C:\a\evil\payload.exe");
        assert!(v.is_empty(), "한 단계 아래를 거부했다: {v:?}");
    }

    #[test]
    fn recursive_delete_needs_its_evidence_inside_the_directory() {
        let v = recursive_with_evidence_at(r"C:\a\evil", r"C:\a\evil\payload.exe");
        assert!(v.is_empty(), "안에 있는 근거를 거부했다: {v:?}");
    }

    #[test]
    fn recursive_delete_with_evidence_elsewhere_is_refused() {
        let v = recursive_with_evidence_at(r"C:\a\evil", r"C:\dir1\somewhere-else.exe");
        assert!(
            v.iter().any(|x| x.message.contains(remedy_sdk::i18n::t(
                "바깥을 가리킵니다",
                "points outside it"
            ))),
            "엉뚱한 곳을 가리키는 근거로 디렉터리를 통째로 지웠다: {v:?}"
        );
    }

    #[test]
    fn recursive_delete_with_an_unknown_evidence_path_is_refused() {
        // 확인하지 못한 것을 통과로 읽으면 가드가 없는 것과 같다.
        let f = Fixture::new();
        let dir = r"C:\a\evil";
        let mut cx = f.cx(&[dir], 1);
        cx.evidence_path = BTreeMap::new();
        let v = check(&[action(1, Op::DirDeleteRecursive, dir)], &cx);
        assert!(
            v.iter().any(|x| x.message.contains(remedy_sdk::i18n::t(
                "알 수 없습니다",
                "cannot tell which path"
            ))),
            "근거의 위치를 모르는데 통과시켰다: {v:?}"
        );
    }

    #[test]
    fn a_sibling_directory_does_not_satisfy_the_recursive_guard() {
        // `C:\a\evil-backup` 안의 증거로 `C:\a\evil` 을 지울 수는 없다.
        let v = recursive_with_evidence_at(r"C:\a\evil", r"C:\a\evil-backup\payload.exe");
        assert!(
            v.iter().any(|x| x.message.contains(remedy_sdk::i18n::t(
                "바깥을 가리킵니다",
                "points outside it"
            ))),
            "접두만 같은 형제 디렉터리가 guard 를 만족시켰다: {v:?}"
        );
    }

    fn kill(seq: u32, image: Option<&str>) -> Action {
        let mut a = action(seq, Op::ProcessKill, "");
        a.target = None;
        a.r#match = image.map(|p| serde_json::json!({ "image_path": p }));
        a
    }

    #[test]
    fn killing_a_critical_process_is_refused() {
        // 종료하면 즉시 시스템이 멈춘다. 악성코드가 같은 이름을 쓰더라도
        // **이 경로**는 겨눌 수 없다.
        let f = Fixture::new();
        for image in [
            r"C:\Windows\System32\lsass.exe",
            r"C:\Windows\System32\csrss.exe",
            r"C:\Windows\System32\wininit.exe",
        ] {
            let v = check(&[kill(1, Some(image))], &f.cx(&[], 1));
            assert!(
                v.iter().any(|x| x.message.contains(remedy_sdk::i18n::t(
                    "즉시 시스템이 멈추는",
                    "halts the system"
                ))),
                "{image} 를 종료하는 계획이 통과했다: {v:?}"
            );
        }
    }

    #[test]
    fn killing_an_impostor_in_a_user_directory_is_allowed() {
        // 임계 프로세스는 **경로**로 판정한다. 사용자 폴더의 같은 이름은
        // 오히려 잡아야 할 것이다.
        let f = Fixture::new();
        let v = check(&[kill(1, Some(r"C:\a\lsass.exe"))], &f.cx(&[], 1));
        assert!(v.is_empty(), "사칭 프로세스를 막았다: {v:?}");
    }

    #[test]
    fn a_kill_without_a_predicate_is_refused() {
        // 무엇을 죽일지 계획이 말하지 않으면 승인할 수도 감사할 수도 없다.
        let f = Fixture::new();
        let v = check(&[kill(1, None)], &f.cx(&[], 1));
        assert!(
            v.iter().any(|x| x.message.contains(remedy_sdk::i18n::t(
                "대상 술어가 없다",
                "has no target predicate"
            ))),
            "{v:?}"
        );
    }

    /// 계획에 **실제로 나오는** Op 으로도 상한이 선다. 이 시험이 없던 동안
    /// G5 는 나올 수 없는 Op 만 세고 있었다 (2026-09-08).
    #[test]
    fn g5_격리도_파일_상한에_들어간다() {
        let mut f = Fixture::new();
        f.limits.total_files = 2;
        let acts: Vec<Action> = (0..6)
            .map(|i| action(i, Op::FileQuarantineOnly, &format!("C:\\a\\b\\f{i}")))
            .collect();
        let v = check(&acts, &f.cx(&[], 1));
        // 기대값도 같은 언어로 짓는다 — 시험은 영어로 돈다(`i18n::current` 기본값).
        assert!(
            v.iter().any(|x| x.gate == "G5"
                && x.message
                    .contains(remedy_sdk::i18n::t("6개", "6 distinct files"))),
            "{v:?}"
        );
    }

    #[test]
    fn g5_distinct_files_over_limit_is_refused() {
        let mut f = Fixture::new();
        f.limits.total_files = 2;
        let acts: Vec<Action> = (0..3)
            .map(|i| action(i, Op::FileDelete, &format!("C:\\a\\b\\f{i}")))
            .collect();
        let v = check(&acts, &f.cx(&[], 1));
        assert!(v.iter().any(|x| x.gate == "G5"), "{v:?}");
    }

    #[test]
    fn g5_same_hash_items_get_their_own_limit() {
        // 랜섬노트 수천 장이 단일 상한에 걸려 치료가 중단되면, 가장 필요한 곳에서
        // 막힌다. 판정 근거가 한 번만 필요했으므로 위험이 개수에 비례하지 않는다.
        let mut f = Fixture::new();
        f.limits.total_files = 2;
        f.limits.same_hash_items = 100;

        let acts: Vec<Action> = (0..50)
            .map(|i| {
                let mut a = action(i, Op::FileDelete, &format!("C:\\a\\b\\note{i}.txt"));
                a.sha256 = Some("same".repeat(16));
                a
            })
            .collect();
        let v = check(&acts, &f.cx(&[], 1));
        assert!(
            v.is_empty(),
            "동일 해시 50장은 별도 상한(100)에 걸리지 않는다: {v:?}"
        );

        // 그런데 서로 다른 파일 3개는 여전히 막힌다. 두 상한은 독립이다.
        let mut mixed = acts.clone();
        for i in 0..3u32 {
            mixed.push(action(1000 + i, Op::FileDelete, &format!("C:\\a\\b\\x{i}")));
        }
        let v2 = check(&mixed, &f.cx(&[], 1));
        assert!(
            v2.iter().any(|x| x
                .message
                .contains(remedy_sdk::i18n::t("서로 다른 파일", "distinct files"))),
            "{v2:?}"
        );
    }

    #[test]
    fn g5_byte_limit() {
        let mut f = Fixture::new();
        f.limits.total_bytes = 100;
        let mut a = action(1, Op::FileDelete, "C:\\a\\b\\big.bin");
        a.size = Some(101);
        let v = check(&[a], &f.cx(&[], 1));
        assert!(
            v.iter()
                .any(|x| x.message.contains(remedy_sdk::i18n::t("바이트", "bytes"))),
            "{v:?}"
        );
    }

    #[test]
    fn g5_spread_across_top_directories() {
        let mut f = Fixture::new();
        f.limits.distinct_top_dirs = 2;
        let acts: Vec<Action> = (0..3)
            .map(|i| action(i, Op::FileDelete, &format!("C:\\dir{i}\\sub\\f")))
            .collect();
        let v = check(&acts, &f.cx(&[], 1));
        assert!(
            v.iter().any(|x| x.message.contains(remedy_sdk::i18n::t(
                "최상위 디렉터리",
                "top-level directories"
            ))),
            "{v:?}"
        );
    }

    #[test]
    fn g5_evidence_group_limit_needs_no_actions() {
        // 그룹 상한은 **Op 0종인 지금도 실제로 걸린다.** P3 에서 유일하게
        // 조작 입력 없이 살아 있는 가드다.
        let mut f = Fixture::new();
        f.limits.evidence_groups = 3;
        let v = check(&[], &f.cx(&[], 4));
        assert_eq!(v.len(), 1);
        assert!(
            v[0].message
                .contains(remedy_sdk::i18n::t("과광범위", "over-broad")),
            "{:?}",
            v[0]
        );
    }

    #[test]
    fn violations_are_collected_not_short_circuited() {
        // 첫 번째만 알려 주면 고치고 다시 돌리기를 반복하게 된다.
        let f = Fixture::new();
        let mut a = action(1, Op::DirDeleteRecursive, "C:\\Windows\\System32");
        a.because.clear();
        let v = check(&[a], &f.cx(&[], 1));
        assert!(v.len() >= 2, "여러 위반을 모아서 알려야 한다: {v:?}");
    }

    #[test]
    fn top_dir_extraction() {
        assert_eq!(top_dir("C:\\a\\b\\c"), Some("C:\\a".into()));
        assert_eq!(top_dir("/a/b/c"), Some("/a".into()));
        assert_eq!(top_dir(""), None);
        // 사용자마다 있는 같은 자리는 한 곳이다 — 자리가 다르면 다른 곳이다.
        let run = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater";
        for hive in [
            "HKCU",
            r"HKU\S-1-5-21-1-2-3-1002",
            r"HKEY_USERS\S-1-5-21-1-2-3-1003",
            r"HKU\S-1-12-1-1-2-3-4",
        ] {
            assert_eq!(
                top_dir(&format!(r"{hive}\{run}")).as_deref(),
                Some(r"HKCU\SOFTWARE"),
                "{hive}"
            );
        }
        for (path, top) in [
            (
                r"HKU\S-1-5-21-1-2-3-1002\Environment\X",
                r"HKCU\Environment",
            ),
            (r"HKU\S-1-5-18\SOFTWARE\X", r"HKU\S-1-5-18"),
            (r"HKU\S-1-5-21-1-2-3-1002", r"HKU\S-1-5-21-1-2-3-1002"),
            ("/HKU/S-1-5-21-1-2-3-1002/x", "/HKU"),
        ] {
            assert_eq!(top_dir(path).as_deref(), Some(top), "{path}");
        }
    }

    /// **여러 사람이 함께 감염된 PC 도 치료한다**(코어 1.40.0) — 사람 수만으로는 상한에 걸리지 않고, 자리의 종류가 늘면
    /// 전처럼 걸린다.
    #[test]
    fn g5_counts_the_same_registry_place_of_many_users_once() {
        let f = Fixture::new();
        let run = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater";
        let mut acts: Vec<Action> = (0..20)
            .map(|i| {
                let hive = format!(r"HKU\S-1-5-21-1-2-3-{}", 1001 + i);
                action(i, Op::RegistryDeleteValue, &format!(r"{hive}\{run}"))
            })
            .collect();
        let spread = |acts: &[Action]| {
            let want = remedy_sdk::i18n::t("최상위 디렉터리", "top-level directories");
            check(acts, &f.cx(&[], 1))
                .iter()
                .any(|x| x.message.contains(want))
        };
        // 수집기는 `SOFTWARE`, 룰은 `Software` 로 적는다 — 같은 키다.
        let hive = r"HKU\S-1-5-21-1-2-3-1001";
        let same = format!(r"{hive}\Software\Microsoft\EventSystem\X");
        acts.push(action(90, Op::RegistryDeleteValue, &same));
        for i in 0..4 {
            acts.push(action(91 + i, Op::FileDelete, &format!(r"C:\dir{i}\sub\f")));
        }
        assert!(!spread(&acts), "사용자 20명의 같은 자리와 다른 자리 넷");
        acts.push(action(95, Op::FileDelete, r"C:\dir4\sub\f"));
        assert!(spread(&acts), "자리의 종류가 여섯이면 전처럼 걸린다");
    }

    // ── G6 의 상한은 대상의 모양마다 다르다 ───────────────────

    #[test]
    fn the_fixed_place_list_matches_the_catalog() {
        // **손으로 든 목록과 카탈로그가 갈라지면 계획이 통째로 거부된다.**
        //
        // `collected_from_a_fixed_place` 는 손목록이고 `Scoping::Fixed` 는
        // 카탈로그다. 둘이 같은 것을 말해야 하는데 강제하는 것이 없었고, 그래서
        // `Op::HostsRestoreLine` 이 빠진 채로 남아 있었다 — Windows 에서는
        // 나머지 셋의 대상이 레지스트리라 `shape_of` 에서 걸러져 드러나지
        // 않았고, Linux 하네스가 `restore: [hosts]` 를 쓰면서 처음 드러났다.
        //
        // 이 시험은 두 방향을 다 본다. 이름 원복 넷과, Fixed subject 가 낼 수
        // 있는 제거 Op 전부.
        for (name, subject, op) in remedy_sdk::catalog::RESTORE_NAMED {
            if subject.info().scoping != remedy_sdk::catalog::Scoping::Fixed {
                continue;
            }
            assert!(
                collected_from_a_fixed_place(op),
                "'{name}' 은 {} 를 되돌리는데 그 subject 는 Scoping::Fixed 다. \
                 {} 를 collected_from_a_fixed_place 에 넣을 것 — 넣지 않으면 \
                 작성자가 선언할 수 없는 자리를 상한에 적으라고 요구하게 된다",
                subject.id(),
                op.info().id
            );
        }

        for subject in remedy_sdk::catalog::Subject::ALL {
            if subject.info().scoping != remedy_sdk::catalog::Scoping::Fixed {
                continue;
            }
            for op in crate::derive::producible_ops(subject) {
                // 파일 계열로 흘러가는 것은 예외다 — `process`·`indicator` 는
                // 자리가 고정이지만 **대상이 파일 경로**라 상한이 진짜로 필요하다.
                if matches!(
                    op,
                    Op::FileQuarantineOnly
                        | Op::FileDelete
                        | Op::FileDeleteOnReboot
                        | Op::ProcessKill
                ) {
                    continue;
                }
                // **`text_config.remove_line` 은 둘이 나눠 쓴다.**
                //
                // `hosts_entry`(Fixed)와 `text_config`(Path)가 같은 Op 을 내므로
                // Op 만 보고는 가를 수 없다. 면제하면 임의 텍스트 파일의 줄
                // 제거가 상한 검사를 통째로 빠져나간다 — 그쪽이 훨씬 나쁘다.
                //
                // 그래서 `remove` 로 hosts 줄을 지우는 계획은 상한 검사를
                // 받는다. 그것이 옳다: hosts 는 `remove` 가 아니라 `restore`
                // 자리이고(22-remediate-recipes.md), `restore` 쪽은 위 첫
                // 순회가 `hosts.restore_line` 으로 이미 덮었다.
                if op == Op::TextConfigRemoveLine {
                    continue;
                }
                assert!(
                    collected_from_a_fixed_place(op),
                    "{} 는 Scoping::Fixed 인데 그것이 내는 {} 가 목록에 없다",
                    subject.id(),
                    op.info().id
                );
            }
        }
    }

    #[test]
    fn a_registry_target_is_not_measured_against_scan_roots() {
        // 레지스트리 값은 파일 시스템 밖에 있다. 경로처럼 대조하면 언제나 밖으로
        // 판정되고, 게이트를 P7 로 올리는 순간 청정 코퍼스에서 예약 작업
        // 200여 건이 전부 이 위반으로 나왔다. P6 까지는 계획될 수 있는 Op 이
        // `file.quarantine_only` 하나뿐이라 드러나지 않았다.
        let f = Fixture::new();
        let cx = f.cx_roots(&[r"C:\a"], 1, &[r"C:\a"]);
        let a = action(1, Op::RegistryDeleteValue, r"HKCU\Software\Evil\Run");
        assert_eq!(check_ceiling(&a, Some(&cx.scan_roots), cx.platform), None);
    }

    #[test]
    fn a_task_registration_path_is_not_measured_against_scan_roots() {
        let f = Fixture::new();
        let cx = f.cx_roots(&[r"C:\a"], 1, &[r"C:\a"]);
        let a = action(1, Op::PersistenceDisable, r"\Microsoft\Windows\Locust");
        assert_eq!(check_ceiling(&a, Some(&cx.scan_roots), cx.platform), None);
    }

    #[test]
    fn a_shape_we_do_not_know_is_still_refused() {
        // **"경로가 아니면 통과" 가 아니라 "아는 모양이면 통과" 다.** 아니면
        // 상한을 우회하는 길이 모양 하나 바꾸는 것으로 열린다.
        let f = Fixture::new();
        let cx = f.cx_roots(&[r"C:\a"], 1, &[r"C:\a"]);
        for odd in ["evil.exe", r"..\..\evil", r"HKZZ\a\b", ""] {
            let a = action(1, Op::FileQuarantineOnly, odd);
            let v = check_ceiling(&a, Some(&cx.scan_roots), cx.platform)
                .unwrap_or_else(|| panic!("통과했다: '{odd}'"));
            assert_eq!(v.gate, "G6");
        }
    }

    #[test]
    fn a_path_outside_the_ceiling_is_still_refused() {
        // 위 시험들이 상한 자체를 없앤 것이 아님을 확인한다.
        let f = Fixture::new();
        let cx = f.cx_roots(&[r"C:\a"], 1, &[r"C:\a"]);
        let a = action(1, Op::FileQuarantineOnly, r"C:\밖\evil.exe");
        let v = check_ceiling(&a, Some(&cx.scan_roots), cx.platform).expect("막아야 한다");
        assert!(
            v.message.contains(remedy_sdk::i18n::t(
                "읽기 상한 밖",
                "outside the read ceiling"
            )),
            "{v:?}"
        );
    }

    // ── 실행 단계 다시 검사 ───────────────────────────────────

    fn rx<'a>(f: &'a Fixture, roots: Option<&'a [String]>) -> Recheck<'a> {
        Recheck {
            limits: &f.limits,
            protected: &f.protected,
            platform: Platform::Windows,
            scan_roots: roots,
        }
    }

    fn says(v: &[Violation], gate: &str, ko: &'static str, en: &'static str) -> bool {
        let want = remedy_sdk::i18n::t(ko, en);
        v.iter().any(|x| x.gate == gate && x.message.contains(want))
    }

    #[test]
    fn recheck_refuses_protected_directories_roots_and_homes() {
        // 상한은 대상을 모두 품는다 — 상한 G6('알 수 없음' · '밖')이 함께 서면 보호 목록 대조를 꺼도 이 시험이 지난다.
        let f = Fixture::new();
        let whole = [r"C:\".to_string()];
        for (op, target) in [
            (Op::FileQuarantineOnly, r"C:\Windows\System32"),
            (Op::FileQuarantineOnly, r"C:\"),
            (Op::FileQuarantineOnly, r"C:\Users\alice"),
            (Op::DirDeleteRecursive, r"C:\Windows\System32\drivers"),
            // 대상 자체는 목록에 없지만 그 안에 보호 디렉터리가 있다.
            (Op::DirDeleteRecursive, r"C:\Windows"),
        ] {
            let v = recheck(&[action(1, op, target)], &rx(&f, Some(&whole)));
            assert!(
                v.iter().any(|x| x.gate == "G6" && x.seq == Some(1)),
                "{op:?} '{target}' 를 받았다: {v:?}"
            );
            assert!(
                !says(&v, "G6", "읽기 상한", "read ceiling"),
                "{op:?} '{target}' 를 보호 목록이 아니라 읽기 상한이 막았다: {v:?}"
            );
        }
    }

    #[test]
    fn recheck_allows_an_individual_file_below_a_protected_directory_like_the_planner() {
        let f = Fixture::new();
        let a = action(1, Op::FileQuarantineOnly, r"C:\Windows\System32\evil.dll");
        let cx = f.cx(&[], 1);
        assert!(recheck(std::slice::from_ref(&a), &cx.shared()).is_empty());
        assert!(check(&[a], &cx).is_empty());
    }

    #[test]
    fn recheck_refuses_a_critical_process_by_its_system_path_only() {
        let f = Fixture::new();
        let v = recheck(
            &[kill(1, Some(r"C:\Windows\System32\lsass.exe"))],
            &rx(&f, None),
        );
        assert!(
            says(&v, "G6", "즉시 시스템이 멈추는", "halts the system"),
            "{v:?}"
        );
        let elsewhere = recheck(&[kill(1, Some(r"C:\a\lsass.exe"))], &rx(&f, None));
        assert!(elsewhere.is_empty(), "{elsewhere:?}");
        let v = recheck(&[kill(1, None)], &rx(&f, None));
        assert!(
            says(&v, "G6", "대상 술어가 없습니다", "has no target predicate"),
            "{v:?}"
        );
    }

    #[test]
    fn recheck_needs_each_written_ceiling_within_this_machines_limit() {
        let f = Fixture::new();
        let roots = vec![r"C:\a".to_string()];
        let cx = rx(&f, Some(&roots));

        let mut k = kill(1, Some(r"C:\a\evil.exe"));
        assert!(
            recheck(&[k.clone()], &cx).is_empty(),
            "기본 상한 그대로는 받는다"
        );
        k.max_targets = Some(f.limits.kill_targets + 1);
        let v = recheck(&[k.clone()], &cx);
        assert!(
            says(
                &v,
                "G5",
                "이 기계의 상한(8)을 넘습니다",
                "exceeds this machine's limit 8"
            ),
            "{v:?}"
        );
        k.max_targets = None;
        let v = recheck(&[k], &cx);
        assert!(
            says(
                &v,
                "G5",
                "상한이 적혀 있지 않습니다",
                "has no target count ceiling"
            ),
            "{v:?}"
        );

        let mut d = action(1, Op::DirDeleteRecursive, r"C:\a\evil");
        assert!(
            recheck(&[d.clone()], &cx).is_empty(),
            "기본 상한 그대로는 받는다"
        );
        d.max_children = Some(f.limits.recursive_children + 1);
        d.max_depth = None;
        let v = recheck(&[d], &cx);
        assert_eq!(v.iter().filter(|x| x.gate == "G5").count(), 2, "{v:?}");
        assert!(
            says(
                &v,
                "G5",
                "하위 항목 수 상한(501)",
                "child count ceiling 501"
            ),
            "{v:?}"
        );
        assert!(
            says(
                &v,
                "G5",
                "깊이 상한이 적혀 있지 않습니다",
                "no depth ceiling"
            ),
            "{v:?}"
        );
    }

    #[test]
    fn recheck_counts_files_without_the_plans_hash_column() {
        let f = Fixture::new();
        let n = f.limits.total_files + 1;
        let acts: Vec<Action> = (1..=n)
            .map(|i| {
                let mut a = action(i, Op::FileQuarantineOnly, &format!(r"C:\a\b\note{i}.txt"));
                a.sha256 = Some("ab".repeat(32));
                a
            })
            .collect();
        let roots = vec![r"C:\a".to_string()];
        let v = recheck(&acts, &rx(&f, Some(&roots)));
        assert!(
            says(&v, "G5", "서로 다른 파일 1001개", "1001 distinct files"),
            "{v:?}"
        );
        // 하나 적으면 받는다 — 상한 자체는 그대로다.
        assert!(recheck(&acts[1..], &rx(&f, Some(&roots))).is_empty());
    }

    #[test]
    fn recheck_refuses_spread_unknown_shapes_and_missing_evidence_together() {
        let f = Fixture::new();
        let mut acts: Vec<Action> = (0..6)
            .map(|i| {
                action(
                    i + 1,
                    Op::FileQuarantineOnly,
                    &format!(r"C:\top{i}\sub\f.exe"),
                )
            })
            .collect();
        acts.push(action(7, Op::FileQuarantineOnly, "evil.exe"));
        let mut bare = action(8, Op::FileQuarantineOnly, r"C:\top0\sub\g.exe");
        bare.because.clear();
        acts.push(bare);

        let roots: Vec<String> = (0..6).map(|i| format!(r"C:\top{i}")).collect();
        let v = recheck(&acts, &rx(&f, Some(&roots)));
        assert!(
            says(&v, "G5", "최상위 디렉터리", "top-level directories"),
            "{v:?}"
        );
        assert!(
            v.iter().any(|x| x.gate == "G6" && x.seq == Some(7)),
            "{v:?}"
        );
        assert!(
            v.iter().any(|x| x.gate == "G7" && x.seq == Some(8)),
            "{v:?}"
        );
    }

    #[test]
    fn recheck_measures_the_read_ceiling_and_an_unknown_one_allows_nothing() {
        let f = Fixture::new();
        let roots = vec![r"C:\a".to_string()];
        let outside = action(1, Op::FileQuarantineOnly, r"C:\b\evil.exe");
        let inside = action(1, Op::FileQuarantineOnly, r"C:\a\evil.exe");
        assert!(recheck(std::slice::from_ref(&inside), &rx(&f, Some(&roots))).is_empty());

        // 상한을 세우지 못한 실행(`None`)과 빈 상한은 같다 — 상한 안이었을 대상도 막는다. 1.36.0 까지는
        // `None` 이면 대조를 건너뛰어 받았다.
        let empty: Vec<String> = Vec::new();
        for unknown in [None, Some(empty.as_slice())] {
            for a in [&outside, &inside] {
                let v = recheck(std::slice::from_ref(a), &rx(&f, unknown));
                assert!(
                    says(&v, "G6", "알 수 없습니다", "is unknown"),
                    "{unknown:?} {:?}: {v:?}",
                    a.target
                );
            }
        }

        let v = recheck(&[outside], &rx(&f, Some(&roots)));
        assert!(
            says(&v, "G6", "읽기 상한 밖", "outside the read ceiling"),
            "{v:?}"
        );

        let whole = action(1, Op::DirDeleteRecursive, r"C:\a");
        let v = recheck(&[whole], &rx(&f, Some(&roots)));
        assert!(
            says(
                &v,
                "G6",
                "scan_roots 상한 자체",
                "the scan_roots ceiling itself"
            ),
            "{v:?}"
        );
    }

    #[test]
    fn a_plan_that_passes_the_planning_guard_passes_the_recheck() {
        // 계획기가 낼 수 있는 모양을 섞은 계획 — 파일 · 보호 디렉터리 하위 파일 · 종료 · 재귀
        // 삭제 · 레지스트리 값 · 예약 작업. 계획 단계를 지나면 같은 입력의 다시 검사도 지난다.
        let f = Fixture::new();
        let dir = r"C:\a\evil";
        let acts = vec![
            action(1, Op::FileQuarantineOnly, r"C:\a\x\evil.js"),
            action(2, Op::FileQuarantineOnly, r"C:\Windows\System32\evil.dll"),
            kill(3, Some(r"C:\a\evil.exe")),
            action(4, Op::DirDeleteRecursive, dir),
            action(5, Op::RegistryDeleteValue, r"HKCU\Software\Evil\Run"),
            action(6, Op::PersistenceDisable, r"\Microsoft\Windows\Locust"),
        ];
        let cx = f.cx(&[dir], 1);
        assert!(super::check(&acts, &cx).is_empty());
        assert!(super::recheck(&acts, &cx.shared()).is_empty());

        // 상한을 세우지 못하면 **상한을 대야 하는 동작만** 막힌다 — 파일 경로 대상(1 · 2 · 4). 종료 ·
        // 레지스트리 값 · 예약 작업(3 · 5 · 6)은 상한을 쓰지 않아 그대로 지난다. 그 갈래는
        // `needs_read_ceiling` 과 같다.
        let refused: Vec<u32> = super::recheck(&acts, &rx(&f, None))
            .iter()
            .filter_map(|v| v.seq)
            .collect();
        assert_eq!(refused, [1, 2, 4]);
        let needs: Vec<u32> = acts
            .iter()
            .filter(|a| needs_read_ceiling(a, Platform::Windows))
            .map(|a| a.seq)
            .collect();
        assert_eq!(needs, refused);
    }

    #[test]
    fn a_fixed_place_op_does_not_need_the_read_ceiling() {
        // 고정 자리에서 수집되는 Op 은 리눅스에서 대상이 파일 경로여도 상한을 쓰지 않는다 — 상한을 세우지 못해도
        // 막히지 않는다.
        let hosts = action(1, Op::HostsRestoreLine, "/etc/hosts");
        assert!(!needs_read_ceiling(&hosts, Platform::Linux));
        assert_eq!(check_ceiling(&hosts, None, Platform::Linux), None);
        let file = action(1, Op::FileQuarantineOnly, "/opt/x/evil");
        assert!(needs_read_ceiling(&file, Platform::Linux));
        assert!(check_ceiling(&file, None, Platform::Linux).is_some());
    }

    #[test]
    fn a_file_action_on_a_registry_or_task_shaped_target_is_refused() {
        // 모양을 글자로 가르므로, 파일을 여는 Op 의 대상을 레지스트리 · 예약 작업 모양으로 적으면 상한 대조를 비켜 간다 —
        // 실행기는 그것을 파일 경로로 연다. 상한이 무엇이든(전체 · 없음) 막는다.
        let whole = [r"C:\".to_string()];
        for target in [
            r"\Users\alice\Documents\thesis.docx",
            r"HKLM\..\..\Users\alice\Documents\thesis.docx",
        ] {
            for op in [
                Op::FileQuarantineOnly,
                Op::DirDeleteRecursive,
                Op::HostsRestoreLine,
            ] {
                let a = action(1, op, target);
                for roots in [Some(&whole[..]), None] {
                    let v = check_ceiling(&a, roots, Platform::Windows);
                    assert!(
                        v.as_ref().is_some_and(|x| x.gate == "G6"),
                        "{op:?} '{target}' 를 받았다"
                    );
                }
            }
        }
        // 리눅스도 같다 — 역슬래시는 보통 글자라 실행기는 지금 폴더의 상대 경로로 연다.
        let linux = action(1, Op::FileDelete, r"HKLM\evil");
        assert!(check_ceiling(&linux, Some(&["/".to_string()]), Platform::Linux).is_some());
        // 대상이 플랫폼마다 레지스트리 · 예약 작업인 Op 은 그 모양 그대로 지난다.
        for (op, target) in [
            (Op::RegistryDeleteValue, r"HKLM\Software\Evil\Run"),
            (Op::PersistenceDelete, r"\Evil\Updater"),
            (
                Op::CertStoreRemove,
                r"HKLM\SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates\AB",
            ),
        ] {
            assert_eq!(
                check_ceiling(&action(1, op, target), None, Platform::Windows),
                None,
                "{op:?} '{target}'"
            );
        }
    }

    #[test]
    fn a_dotted_path_is_refused_whatever_the_ceiling() {
        // 상한 · 보호 목록은 글자로 견준다 — `<상한>\..\<밖>` 은 글자로는 상한 '안' 이다. 고정 자리 Op 도 막는다(보호
        // 목록이 같은 글자 대조다). 동작마다의 검사 전체로 잰다 — 두 단계가 함께 지나는 자리다.
        let f = Fixture::new();
        let linux = Protected::new(Platform::Linux, |s| s.to_string());
        let check_on = |a: &Action, roots: &[String], protected: &Protected| {
            check_action(
                a,
                &Recheck {
                    limits: &f.limits,
                    protected,
                    platform: protected.platform(),
                    scan_roots: Some(roots),
                },
            )
        };
        let tree = [r"C:\lab\tree".to_string()];
        for target in [
            r"C:\lab\tree\..\outside\victim.evil",
            r"C:\lab\tree\.\x.evil",
            r"C:\lab\tree\.. \outside\victim.evil",
            r"C:\lab\tree\...\x.evil",
        ] {
            let v = check_on(
                &action(1, Op::FileQuarantineOnly, target),
                &tree,
                &f.protected,
            );
            assert!(
                matches!(v.as_slice(), [x] if x.gate == "G6" && x.message.contains("'..'")),
                "'{target}' 를 받았다: {v:?}"
            );
        }
        let srv = ["/srv/lab/tree".to_string()];
        for (op, target) in [
            (Op::FileQuarantineOnly, "/srv/lab/tree/../outside/victim"),
            (Op::FileQuarantineOnly, "/srv/lab/tree/./x"),
            (
                Op::PersistenceDelete,
                "/etc/systemd/system/../../../home/alice/thesis",
            ),
        ] {
            let v = check_on(&action(1, op, target), &srv, &linux);
            assert!(
                matches!(v.as_slice(), [x] if x.message.contains("'..'")),
                "{op:?} '{target}' 를 받았다: {v:?}"
            );
        }
        // 이름 안의 점은 성분이 아니다 — 리눅스의 숨은 폴더 이름(`...` · `. `)도 그대로 받는다.
        for target in [
            "/srv/lab/tree/a..b",
            "/srv/lab/tree/.../x",
            "/srv/lab/tree/. /x",
        ] {
            assert_eq!(
                check_on(&action(1, Op::FileQuarantineOnly, target), &srv, &linux),
                [],
                "'{target}'"
            );
        }
        assert_eq!(
            check_on(
                &action(1, Op::FileQuarantineOnly, r"C:\lab\tree\a..b.evil"),
                &tree,
                &f.protected
            ),
            []
        );
    }

    /// **자리가 정해진 동작은 그 자리에서만 한다** — 상한을 비켜 가는 동작이 아무 파일이나 가리키면 상한이 없는 것과
    /// 같다. 사유가 그 자리 이야기인지 함께 본다(보호 목록에 먼저 걸리는 대상으로는 이 검사를 재지 못한다).
    #[test]
    fn an_action_tied_to_a_fixed_place_runs_only_there() {
        let f = Fixture::new();
        let linux = Protected::new(Platform::Linux, |s| s.to_string());
        let why = |protected: &Protected, op, target: &str| {
            let cx = Recheck {
                limits: &f.limits,
                protected,
                platform: protected.platform(),
                scan_roots: None,
            };
            check_action(&action(1, op, target), &cx)
        };
        for (protected, op, target) in [
            (&linux, Op::PersistenceDelete, "/home/alice/thesis.txt"),
            (&linux, Op::PersistenceDisable, "/srv/app/data.db:3"),
            (&linux, Op::ServiceDelete, "/srv/app/x.service"),
            (&linux, Op::AutorunRemove, "/home/alice/.bashrc"),
            (&linux, Op::CertStoreRemove, "/srv/app/tls.pem"),
            (&linux, Op::HostsRestoreLine, "/srv/app/hosts"),
            (&f.protected, Op::HostsRestoreLine, r"C:\a\hosts"),
            (&f.protected, Op::PersistenceDelete, r"C:\a\notes.txt"),
            (&f.protected, Op::AutorunRemove, r"C:\a\notes.txt"),
        ] {
            let v = why(protected, op, target);
            assert!(
                matches!(v.as_slice(), [x] if x.gate == "G6" && x.message.contains("fixed place")),
                "{op:?} '{target}' 를 받았다: {v:?}"
            );
        }
        for (protected, op, target) in [
            (&linux, Op::PersistenceDelete, "/etc/cron.d/x:3"),
            (&linux, Op::PersistenceDelete, "/var/spool/cron/root:1"),
            (&linux, Op::ServiceStop, "/etc/systemd/system/x.service"),
            (
                &linux,
                Op::AutorunRemove,
                "/home/alice/.config/autostart/x.desktop",
            ),
            (&linux, Op::HostsRestoreLine, "/etc/hosts"),
            (
                &f.protected,
                Op::HostsRestoreLine,
                r"C:\Windows\System32\drivers\etc\hosts",
            ),
            (&f.protected, Op::PersistenceDelete, r"\Evil\Updater"),
            (
                &f.protected,
                Op::AutorunRemove,
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Evil",
            ),
        ] {
            assert_eq!(why(protected, op, target), [], "{op:?} '{target}'");
        }
    }

    /// 확장 제거는 폴더를 통째로 지운다 — 보호 디렉터리에 걸친 자리에서는 하지 않는다. 사용자 프로필의 확장은 그대로
    /// 지운다.
    #[test]
    fn an_extension_folder_touching_a_protected_place_is_refused() {
        let f = Fixture::new();
        let roots = [r"C:\".to_string()];
        let cx = rx(&f, Some(&roots));
        for target in [
            r"C:\Windows\System32\Extensions\abcd",
            r"C:\Windows\System32",
            r"C:\Windows",
            r"C:\Users\alice",
        ] {
            let v = check_action(&action(1, Op::BrowserExtRemove, target), &cx);
            assert!(
                matches!(v.as_slice(), [x] if x.message.contains("extension folder")),
                "'{target}' 를 받았다: {v:?}"
            );
        }
        let normal =
            r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Extensions\abcd";
        assert_eq!(
            check_action(&action(1, Op::BrowserExtRemove, normal), &cx),
            []
        );
        // 보호 디렉터리 안의 파일 하나를 격리하는 것은 그대로다.
        let file = action(1, Op::FileQuarantineOnly, r"C:\Windows\System32\evil.dll");
        assert_eq!(check_action(&file, &cx), []);
    }

    /// **우리의 격리물 · 저널 · 열쇠는 어느 동작으로도 지우지 않는다** — 다른 보호 디렉터리와 달리 하위의 파일 하나도
    /// 열지 않는다. 다르게 적은 것도 같다.
    #[test]
    fn our_own_records_are_never_a_target() {
        let f = Fixture::new();
        let linux = Protected::new(Platform::Linux, |s| s.to_string());
        let (win_roots, linux_roots) = ([r"C:\".to_string()], ["/".to_string()]);
        let refused = |op, target: &str| {
            let (protected, roots) = if target.starts_with('/') {
                (&linux, &linux_roots)
            } else {
                (&f.protected, &win_roots)
            };
            let cx = Recheck {
                limits: &f.limits,
                protected,
                platform: protected.platform(),
                scan_roots: Some(roots),
            };
            !check_action(&action(1, op, target), &cx).is_empty()
        };
        for op in [
            Op::FileQuarantineOnly,
            Op::FileDelete,
            Op::FileDeleteOnReboot,
            Op::TextConfigRemoveLine,
            Op::StructuredConfigRemoveKey,
        ] {
            for target in [
                r"C:\ProgramData\remedy\quarantine\r1.rq",
                r"c:\programdata\REMEDY\journal\r1.jsonl",
                r"C:\ProgramData\remedy\machine.key",
                "/var/lib/remedy/quarantine/r1.rq",
                "/var/lib/remedy/machine.key",
            ] {
                assert!(refused(op, target), "{op:?} '{target}' 를 받았다");
            }
            // 이름만 닮은 옆 폴더는 우리 것이 아니다.
            for target in [r"C:\ProgramData\remedy-other\x", "/var/lib/remedy2/x"] {
                assert!(!refused(op, target), "{op:?} '{target}'");
            }
        }
    }

    /// 재귀 삭제 대상이 상한 자체인지는 **접은 자리**로 견준다 — 상한이 겹쳐 있으면 안쪽 상한을 다르게 적은 대상이
    /// 바깥 상한 '안' 으로 읽혀 상한 폴더를 통째로 지운다.
    #[test]
    fn the_ceiling_itself_is_recognized_however_it_is_spelled() {
        let f = Fixture::new();
        let roots = [r"C:\a".to_string(), r"C:\a\b".to_string()];
        let whole = |target: &str| {
            let a = Action {
                max_children: Some(1),
                max_depth: Some(1),
                ..action(1, Op::DirDeleteRecursive, target)
            };
            check_action(&a, &rx(&f, Some(&roots)))
        };
        for target in [r"C:\a\b", r"C:\a\\b", r"c:\A\B\"] {
            let v = whole(target);
            assert!(
                matches!(v.as_slice(), [x] if x.message.contains("ceiling itself")),
                "'{target}' 를 받았다: {v:?}"
            );
        }
        assert_eq!(whole(r"C:\a\\b\evil"), []);
    }

    /// 보호 대상을 다른 표기로 적어도 막는다 — 고정 자리 Op 과 재귀 삭제까지. 상한은 전부를 덮게 둔다: 막은 것이 상한이
    /// 아니라 표기 · 보호 목록이어야 한다.
    #[test]
    fn a_protected_place_is_refused_however_it_is_spelled() {
        let win = Protected::new(Platform::Windows, |s| {
            s.replace("%SystemRoot%", r"C:\Windows")
                .replace("%ProgramFiles(x86)%", r"C:\Program Files (x86)")
                .replace("%ProgramFiles%", r"C:\Program Files")
                .replace("%ProgramData%", r"C:\ProgramData")
        });
        let linux = Protected::new(Platform::Linux, |s| s.to_string());
        let limits = Limits::default();
        let refused = |protected: &Protected, roots: &[String], op, target: &str| {
            let cx = Recheck {
                limits: &limits,
                protected,
                platform: protected.platform(),
                scan_roots: Some(roots),
            };
            let a = Action {
                max_children: Some(1),
                max_depth: Some(1),
                ..action(1, op, target)
            };
            let v = super::recheck(&[a], &cx);
            assert!(v.iter().all(|x| x.gate == "G6"), "{target}: {v:?}");
            !v.is_empty()
        };

        let c = [r"C:\".to_string()];
        for target in [
            r"C:\ProgramData.\remedy",
            r"C:\ProgramData\remedy.",
            r"C:\ProgramData\remedy ",
            r"C:\ProgramData\\remedy",
            r"C:\ProgramData\x\..\remedy",
            r"C:\ProgramData\remedy::$INDEX_ALLOCATION",
            r"C:\\Windows",
            r"C:\Windows.",
        ] {
            assert!(
                refused(&win, &c, Op::DirDeleteRecursive, target),
                "'{target}' 의 재귀 삭제를 받았다"
            );
        }
        let all = ["/".to_string()];
        for target in [
            "//usr",
            "/opt/..//usr",
            "/opt/../usr",
            "//var/lib",
            "/var//lib/remedy",
        ] {
            assert!(
                refused(&linux, &all, Op::DirDeleteRecursive, target),
                "'{target}' 의 재귀 삭제를 받았다"
            );
        }
        for op in [Op::FileDelete, Op::HostsRestoreLine, Op::PersistenceDelete] {
            assert!(refused(&linux, &all, op, "//etc/x"), "{op:?}");
            assert!(refused(&linux, &all, op, "/etc//x"), "{op:?}");
        }

        // **정상 치료는 그대로다.** 정규 표기의 보호 하위 파일, 보호 대상이 아닌 겹친 구분자, 이름 끝이 빈칸인 별도 폴더.
        assert!(!refused(&linux, &all, Op::FileDelete, "/etc/x"));
        assert!(!refused(
            &linux,
            &all,
            Op::FileDelete,
            "//.config/autostart/x"
        ));
        assert!(!refused(&linux, &all, Op::DirDeleteRecursive, "/opt//evil"));
        assert!(!refused(
            &win,
            &c,
            Op::FileDelete,
            r"C:\Windows\System32\evil.dll"
        ));
        assert!(!refused(&win, &c, Op::FileDelete, r"C:\Temp\\evil.js"));
        assert!(!refused(
            &win,
            &c,
            Op::DirDeleteRecursive,
            r"C:\Windows \System32"
        ));
        assert!(!refused(
            &win,
            &c,
            Op::FileDeleteStream,
            r"C:\Temp\a.exe:Zone.Identifier"
        ));
    }
}
