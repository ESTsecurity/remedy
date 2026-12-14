//! 룰을 찾고, **쓸 수 있는지 확인하고, 확인한 그대로 읽는다** — 룰을 읽는 문은 이 모듈 하나다.
//!
//! # 왜 필요한가
//!
//! `run`·`scan` 은 `--plugin <경로>` 를 요구한다. 그것이 옳다 — 운영자가 무엇을
//! 돌릴지 명시하는 자리다. 그러나 홈페이지에서 받아 더블클릭한 사람에게는 칠
//! 자리가 없다. 그래서 안내 모드(`guided`)는 실행 파일 옆의 룰 폴더를 찾아
//! 고를 거리로 올린다([`beside`]).
//!
//! # 검증이 없으면 쓰지 않는다
//!
//! 찾은 것을 그냥 쓰지 않는다. `plugin verify` 와 **같은 사슬**을 지나야 한다 —
//! 앵커 → 서명된 매니페스트 → 파일 목록 대조([`usable`]). 그 사슬의 첫 고리인 신뢰 앵커가
//! 이 빌드에 없으면 **거절한다.** 경고하고 진행하는 선택지도
//! 있었지만, 그러면 검증 없는 자동 탐색이 제품에 들어간다 (결정 2026-09-08).
//!
//! # 명령줄도 같은 사슬이다 — [`open_rule`]
//!
//! `collect` · `evaluate` · `plan` · `scan` · `run` · `verify` 와 메뉴가 넘기는 모든 길은 룰을 [`open_rule`] 로만
//! 읽는다. 디스크에서 룰을 읽는 함수(`load_manifest` · `load_rules`)는 이 모듈 밖에 보이지 않는다 — 관문을 건너뛰는
//! 적재는 컴파일되지 않는다.
//!
//! - **앵커가 박힌 빌드(배포본)**: 룰 폴더의 서명을 메뉴와 같은 사슬로 확인하고, 확인할 때 읽은 **그 바이트**에서
//!   `plugin.yaml` 과 `rules/*.yar` 을 꺼내 해석한다(`remedy_trust::SignedDir`). 확인한 뒤 디스크를 다시 읽지 않는다.
//!   `--public-key` 는 쓰지 않는다 — 박힌 앵커만이다. 폐기 · 허용 목록도 같다: `scan` · `run` · `verify` · `plan` 에
//!   준 `--public-key` 는 갈래 머리에서 4 로 거절한다([`anchor_only`]). 서명이 없거나 내용이 서명과 다른 룰 폴더는
//!   종료 5 로 쓰지 않는다. 없는 `--plugin` 파일 · 해석 오류는 지금처럼 4 다.
//! - **앵커가 없는 빌드(개발 빌드)**: 확인할 방법이 없으므로 지금까지처럼 디스크에서 읽는다 — 오류가 나는 차례까지
//!   그대로다. 시험이 짓는 바이너리가 이것이다.
//!
//! 표시에만 쓰는 다시 읽기는 [`peek`] 하나다 — 고르는 화면의 이름 · 차례를 정할 뿐 무엇을 돌릴지는 정하지 않는다.
//! 작성자 도구 `plugin lint` 는 룰을 실행하지 않고 진단만 내므로 이 문 밖이다(서명 전의 룰에 돈다).

use crate::{ui, Failure};
use remedy_sdk::artifact::Reason;
use remedy_sdk::catalog::Platform;
use remedy_sdk::i18n::Lang;
use remedy_sdk::manifest::{PluginKind, PluginManifest};
use std::borrow::Cow;
use std::path::{Path, PathBuf};

/// 찾은 플러그인 하나.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// `plugin.yaml` 의 경로.
    pub path: PathBuf,
    /// 그 디렉터리 — 검증과 룰 적재가 보는 자리다.
    pub dir: PathBuf,
}

/// 왜 쓸 수 없는가. **화면 문구는 부르는 쪽이 만든다** — 이 모듈은 사실만 낸다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unusable {
    /// 이 빌드에 신뢰 앵커가 박혀 있지 않다. 검증 자체가 불가능하다.
    NoAnchor,
    /// 서명 매니페스트나 서명 파일이 없다 — 서명되지 않은 꾸러미다.
    NotSigned(String),
    /// 서명이 맞지 않거나 파일 목록이 어긋난다.
    Tampered(String),
}

impl Unusable {
    /// 받지 않은 까닭 — 고객 화면의 한 문장(합쇼체 · 두 언어). `folder` 는 그 룰 폴더다.
    pub(crate) fn reason(&self, lang: Lang, folder: &Path) -> String {
        let advice = match self {
            Unusable::NoAnchor => lang.t("배포본으로 실행하십시오.", "run an official release."),
            Unusable::NotSigned(_) => lang.t(
                "배포처에서 받은 것이 맞는지 확인하십시오.",
                "check that it came from the vendor.",
            ),
            Unusable::Tampered(_) => lang.t(
                "배포처에서 다시 받으십시오.",
                "download it again from the vendor.",
            ),
        };
        format!("{} — {advice}", self.short(lang, folder))
    }

    /// [`Unusable::reason`] 의 앞 절 — 다른 문장 안에 넣을 때(재부팅 뒤 검사의 예약 안내) 쓴다.
    fn short(&self, lang: Lang, folder: &Path) -> String {
        let f = folder.display();
        match self {
            Unusable::NoAnchor => lang.pick(
                format!("이 프로그램은 룰 폴더의 서명을 확인할 수 없어 쓰지 않았습니다: {f}"),
                format!(
                    "This program cannot verify the rule folder's signature, so it was not used: {f}"
                ),
            ),
            Unusable::NotSigned(_) => lang.pick(
                format!("이 룰 폴더에는 서명이 없어 쓰지 않았습니다: {f}"),
                format!("This rule folder is not signed, so it was not used: {f}"),
            ),
            Unusable::Tampered(_) => lang.pick(
                format!("이 룰 폴더의 내용이 서명한 것과 달라 쓰지 않았습니다: {f}"),
                format!("This rule folder differs from what was signed, so it was not used: {f}"),
            ),
        }
    }

    /// 무엇이 어긋났는가(없는 서명 파일 · 다른 파일 목록) — 서명 사슬의 기술적 세부라 화면에는 `--verbose` 일
    /// 때만, 회차 로그에는 늘 적는다([`refuse`]). 화면 언어를 따른다.
    fn detail(&self) -> Option<&str> {
        match self {
            Unusable::NoAnchor => None,
            Unusable::NotSigned(d) | Unusable::Tampered(d) => Some(d),
        }
    }

    /// 상태 파일의 `detail` 낱말 — 원인은 `rule_signature_refused` 다.
    pub(crate) fn word(&self) -> &'static str {
        match self {
            Unusable::NoAnchor => "no_anchor",
            Unusable::NotSigned(_) => "not_signed",
            Unusable::Tampered(_) => "tampered",
        }
    }
}

/// 실행 파일 옆에서 플러그인을 찾는다. **읽기만 한다.**
///
/// 두 자리를 본다 — 실행 파일과 나란히 놓인 `plugin.yaml`, 그리고
/// `plugins/<이름>/plugin.yaml`. 배포물이 그 두 모양 중 하나이기 때문이고,
/// 더 깊이 뒤지지 않는다: 깊이 뒤질수록 "옆에 놓기만 하면 된다" 는 공격면이
/// 넓어진다.
///
/// 이름 순으로 돌려준다 — 같은 꾸러미에서 늘 같은 차례가 나와야 사람이 고른
/// 번호가 뜻을 갖는다.
pub fn beside(exe: &Path) -> Vec<Found> {
    let Some(root) = exe.parent() else {
        return Vec::new();
    };
    let mut out = Vec::new();

    let flat = root.join("plugin.yaml");
    if flat.is_file() {
        out.push(Found {
            dir: root.to_path_buf(),
            path: flat,
        });
    }

    let nest = root.join("plugins");
    if let Ok(rd) = std::fs::read_dir(&nest) {
        let mut dirs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        for d in dirs {
            let p = d.join("plugin.yaml");
            if p.is_file() {
                out.push(Found { dir: d, path: p });
            }
        }
    }
    out
}

/// 꾸러미의 룰 버전 — 실행 파일 옆 `plugins/RULES-VERSION`(`remedy_sdk::rules_version`). **화면에 적기만 한다** —
/// 서명 밖의 파일이라 무엇을 돌릴지 정하는 데 쓰지 않는다. 없거나 · 보통 파일이 아니거나(장치 · 파이프는 읽다가
/// 멈출 수 있다) · 64바이트를 넘거나 · 꼴이 틀리면 `None` 이고, 머리말은 지금처럼 엔진 버전만 적는다.
pub fn rules_version(exe: &Path) -> Option<String> {
    let p = exe
        .parent()?
        .join("plugins")
        .join(remedy_sdk::rules_version::FILE);
    let meta = std::fs::metadata(&p).ok()?;
    if !meta.is_file() || meta.len() > 64 {
        return None;
    }
    let text = std::fs::read_to_string(&p).ok()?;
    remedy_sdk::rules_version::parse(&text).map(str::to_string)
}

/// 이 실행 파일 옆의 룰 버전 — 머리말과 `--version` 이 부른다.
pub fn rules_version_here() -> Option<String> {
    rules_version(&std::env::current_exe().ok()?)
}

/// 메뉴의 묶음과 그 룰을 꾸러미에 더한 날(`added` · 코어 1.25.0) — 매니페스트를 한 번 읽는다.
///
/// 묶음은 **하는 일로 가른다**(코어 1.16.0): 악성코드 탐지 · 제거(0) → 취약점 점검(1) → 원격 점검(2). 이름순
/// 하나였을 때는 새 룰이 이름이 놓이는 자리에 끼어 뒤 번호가 밀렸고(1.15.0 의 Apache 가 2번), 치료 · 탐지 · 취약점
/// 점검 · 원격이 섞였다. `kind: check` 는 상태(취약한 판 · 노출된 설정)를 보는 룰이고, 감염을 보는 탐지만 하는 룰은
/// `kind` 를 두지 않는다(`24-check-plugins.md`) — 그래서 같은 사고의 `<사고>-1-check` · `<사고>-2-clean` 은 둘 다
/// 악성코드 묶음에 들어 폴더 이름의 차례를 지킨다. 매니페스트를 읽지 못하면 악성코드 묶음 · 날 없음으로 둔다 — 고를
/// 거리에서 빼는 판단은 서명 검증이 한다.
fn menu_facts(path: &Path) -> (u8, Option<i64>) {
    let m = peek(path);
    let group = match &m {
        Some(m) if m.network.is_some() => 2,
        Some(m) if m.kind == Some(PluginKind::Check) => 1,
        _ => 0,
    };
    (group, m.and_then(|m| m.added_day()))
}

/// 고르는 화면 · *모두 검사* 의 차례 — **새로 추가된 항목이 먼저**(코어 1.25.0 · 가장 새 날부터 ·
/// `remedy_sdk::manifest::is_recent`), 그다음이 하는 일 묶음([`menu_facts`])의 차례다. 새 위협 소식을 듣고 받은 사람이 맨 위
/// 검사 줄 바로 아래에서 그 항목을 고르게 한다(2026-11-19 — 전에는 nginx2root 점검이 이름순 자리인 9번이었다).
/// **안정 정렬**이라 같은 칸 안은 [`beside`] 의 이름순이 그대로 남는다 — 새로 추가된 항목이 없는 꾸러미는 전과 같다.
pub fn in_menu_order(found: &mut [Found]) {
    let facts: Vec<(u8, Option<i64>)> = found.iter().map(|f| menu_facts(&f.path)).collect();
    let newest = facts.iter().filter_map(|(_, day)| *day).max();
    let mut keyed: Vec<_> = facts
        .iter()
        .zip(found.iter().cloned())
        .map(|(&(group, day), f)| {
            let recent = remedy_sdk::manifest::is_recent(day, newest);
            let newer_first = std::cmp::Reverse(if recent { day.unwrap_or(0) } else { 0 });
            ((!recent, newer_first, group), f)
        })
        .collect();
    keyed.sort_by_key(|(key, _)| *key);
    for (slot, (_, f)) in found.iter_mut().zip(keyed) {
        *slot = f;
    }
}

/// 이 꾸러미를 써도 되는가 — `plugin verify` 와 **같은 사슬**이다.
///
/// `anchor_b64` 는 빌드에 박힌 앵커(`EMBEDDED_ANCHOR`). `None` 이면 검증할 방법이
/// 없으므로 [`Unusable::NoAnchor`] 다.
///
/// # 폐기 목록은 여기서 보지 않는다
///
/// 그것은 상태 디렉터리를 읽는 일이고 부르는 쪽이 그 경로를 안다 — 검사 · 치료 ·
/// 유지 확인이 룰을 해석한 뒤 · 적용하기 전에 `revocation_gate` 로 본다. 여기는 **꾸러미 자체가
/// 우리 것인가** 만 답한다 — `plugin verify` 도 그 순서다.
pub fn usable(dir: &Path, anchor_b64: Option<&str>) -> Result<(), Unusable> {
    open_dir(dir, anchor_b64).map(drop)
}

/// [`usable`] 의 사슬 — 통과하면 확인한 바이트를 든 폴더다. [`open_rule`] 도 이것을 지난다(메뉴와 명령줄이 같은 판정).
fn open_dir(dir: &Path, anchor_b64: Option<&str>) -> Result<remedy_trust::SignedDir, Unusable> {
    let Some(b64) = anchor_b64 else {
        return Err(Unusable::NoAnchor);
    };
    // 영어는 오류 글만 싣는다 — 그 글이 이미 'the trust anchor (public key) could not be read: …' 라 머리를 또
    // 붙이면 같은 말이 두 번이다(remedy-net 의 같은 갈래와 같은 꼴). 한국어는 바뀌기 전 글 그대로다.
    let anchor = remedy_trust::Anchor::from_base64(b64).map_err(|e| {
        Unusable::Tampered(
            ui().lang
                .pick(format!("신뢰 앵커를 읽지 못했습니다: {e}"), e.to_string()),
        )
    })?;

    // **없는 것과 틀린 것을 나눈다.** 미서명 꾸러미는 "서명이 없다" 로 보고돼야
    // 하고, 그것을 "검증 실패" 와 뭉뚱그리면 받는 사람이 원인을 찾는 데 시간을
    // 쓴다 (`cmd_plugin_verify` 가 같은 이유로 같게 나눈다).
    remedy_trust::SignedDir::open(&anchor, dir).map_err(|e| match e {
        remedy_trust::OpenError::Unsigned { path, .. } => {
            Unusable::NotSigned(path.display().to_string())
        }
        other => Unusable::Tampered(other.to_string()),
    })
}

// ─────────────────────────────────────────────── 룰을 읽는 문

/// 문을 지나 읽은 룰 — 명령줄과 메뉴의 모든 길이 [`open_rule`] 로만 이것을 얻는다.
pub(crate) struct Rule {
    /// 해석한 `plugin.yaml`. 배포 빌드에서는 서명을 확인한 바이트에서 왔다 — 폐기 판정의 신원(id · version)도 여기다.
    pub(crate) manifest: PluginManifest,
    rules: Rules,
    origin: Origin,
}

/// 결과 파일 머리의 룰 신원([`Rule::identity`])을 지을 재료 — 문을 지날 때 **이미 읽은 바이트**에서 낸다.
enum Origin {
    /// 개발 빌드 — 읽은 룰 파일의 이름(부른 경로의 마지막 칸 — 대소문자도 부른 그대로)과 그 글의 sha256.
    Disk { name: String, sha256: String },
    /// 배포 빌드 — 서명을 확인한 `MANIFEST` 바이트의 sha256 과 그 앵커의 key id.
    Signed {
        manifest_sha256: String,
        key_id: Option<String>,
    },
}

/// 룰의 `rules/*.yar` — 개발 빌드는 부르는 쪽이 꺼낼 때 디스크에서 읽고(오류가 나는 차례가 지금까지와 같다), 배포
/// 빌드는 서명을 확인할 때 읽은 바이트에서 이미 꺼내 두었다.
enum Rules {
    OnDisk(String),
    Signed(Vec<(String, String)>),
}

impl Rule {
    /// `(이름, 글)` 목록 — 이름은 `rules/<파일>`, 차례는 이름순이다(두 빌드가 같은 집합 · 같은 이름 · 같은 차례).
    pub(crate) fn rules(&self) -> Result<Cow<'_, [(String, String)]>, Failure> {
        match &self.rules {
            Rules::OnDisk(path) => load_rules(path).map(Cow::Owned),
            Rules::Signed(r) => Ok(Cow::Borrowed(r)),
        }
    }

    /// 결과 파일 머리에 실을 이 룰의 신원(`plugins[0]`) — `rules` 는 [`Rule::rules`] 가 낸 그 목록이다. 둘 다 `sha256:`
    /// 접두이고, 폴더를 걷거나 디스크를 더 읽지 않아 실패하는 길이 없다.
    ///
    /// - 배포 빌드: digest 는 서명을 확인한 `MANIFEST` 바이트의 sha256(`sha256sum <룰 폴더>/MANIFEST` 와 같다), signer
    ///   는 그 서명 키의 minisign key id.
    /// - 개발 빌드: 읽은 룰 파일(부른 경로의 이름)과 `rules/*.yar` 로 `MANIFEST` 와 같은 꼴의 목록을 지어 그 sha256 이고,
    ///   signer 는 없다. 서명 목록에는 다른 파일(`RELEASE.md` 등)도 들므로 같은 룰의 배포본 값과 다르다.
    pub(crate) fn identity(&self, rules: &[(String, String)]) -> remedy_sdk::artifact::PluginRef {
        let (digest, signer) = match &self.origin {
            Origin::Signed {
                manifest_sha256,
                key_id,
            } => (manifest_sha256.clone(), key_id.clone()),
            Origin::Disk { name, sha256 } => {
                let mut list = std::collections::BTreeMap::new();
                list.insert(name.clone(), sha256.clone());
                for (rel, text) in rules {
                    list.insert(rel.clone(), remedy_trust::sha256_hex(text.as_bytes()));
                }
                let manifest = remedy_trust::Manifest::render(&list);
                (remedy_trust::sha256_hex(manifest.as_bytes()), None)
            }
        };
        remedy_sdk::artifact::PluginRef {
            id: self.manifest.id.clone(),
            version: self.manifest.version.clone(),
            digest: format!("sha256:{digest}"),
            signer,
        }
    }
}

/// 룰을 연다 — **룰을 읽는 유일한 문**(모듈 문서). `anchor` 는 빌드에 박힌 앵커(`EMBEDDED_ANCHOR`)다.
///
/// 박힌 빌드는 `path` 의 폴더를 [`usable`] 과 같은 사슬로 확인하고, 확인한 바이트에서 `plugin.yaml` 과 그 폴더의
/// `rules/<이름>.yar`(직계 · 확장자 대소문자 무시)을 꺼내 해석한다. 받지 않으면 종료 5 와 까닭 한 문장이다
/// ([`Unusable::reason`]). 없는 파일 · 해석 · 의미 검사의 오류는 두 빌드 모두 4 다.
pub(crate) fn open_rule(path: &str, anchor: Option<&str>) -> Result<Rule, Failure> {
    let Some(b64) = anchor else {
        let (manifest, origin) = load_manifest(path)?;
        return Ok(Rule {
            manifest,
            rules: Rules::OnDisk(path.to_string()),
            origin,
        });
    };
    let (signed, text) = open_signed(path, b64).map_err(refuse)?;
    let manifest = parse_manifest(path, &text)?;
    let rules = signed_rules(&signed, path)?;
    Ok(Rule {
        manifest,
        rules: Rules::Signed(rules),
        origin: Origin::Signed {
            manifest_sha256: signed.manifest_sha256().to_string(),
            key_id: signed.key_id().map(str::to_string),
        },
    })
}

/// **이 기계를 보는 룰**을 연다 — `evaluate` · `plan` 이 쓰고, 이 기계에서 돌리는 명령은 [`open_here`] 로 이것을 지난다.
///
/// 네트워크 점검 룰(`network`)은 이 기계에서 모으고 판정할 것이 없다. 그 룰로 이 명령들을 돌리면 빈
/// 결과가 *깨끗함* 으로 읽히므로, 어떻게 돌리는지 말하고 멈춘다(`scan` · `run` 은 `main` 이 먼저
/// 동반 프로그램 쪽으로 보낸다 — 여기 닿는 것은 그 길을 지나지 않은 호출이다).
pub(crate) fn open_local(path: &str, anchor: Option<&str>) -> Result<Rule, Failure> {
    let rule = open_rule(path, anchor)?;
    let m = &rule.manifest;
    // 데이터 룰(코어 1.12.0)은 판정 기준을 담을 뿐 이 기계에서 볼 것이 없다 — 빈 결과가 *깨끗함* 으로
    // 읽히지 않게 무엇인지 말하고 멈춘다.
    if m.kind == Some(PluginKind::Data) {
        return Err(unusable(
            "data_rule",
            ui().lang.pick(
                format!(
                    "이 룰은 동반 프로그램(remedy-net)이 읽는 판정 기준만 담았습니다 — 검사하는 룰이 아닙니다: {path}"
                ),
                format!(
                    "This rule only holds the criteria the companion program (remedy-net) reads — it is not a rule that checks anything: {path}"
                ),
            ),
        ));
    }
    if m.network.is_some() {
        return Err(unusable(
            "network_rule",
            ui().lang.pick(
                format!(
                    "이 룰은 네트워크로 점검합니다 — 이 명령으로는 돌릴 수 없습니다.\n  \
                     remedy scan --plugin {path} --out-dir <폴더> --url <주소> 로 실행하거나, \
                     인자 없이 띄워 메뉴에서 고르십시오."
                ),
                format!(
                    "This rule checks over the network — this command cannot run it.\n  \
                     Use remedy scan --plugin {path} --out-dir <folder> --url <address>, \
                     or start remedy without arguments and pick it from the menu."
                ),
            ),
        ));
    }
    Ok(rule)
}

/// 준 룰을 이 엔진 · 이 기계에서 돌릴 수 없다(4 · `rule_unusable`) — `detail` 은 그 까닭의 낱말이다.
fn unusable(detail: &'static str, message: String) -> Failure {
    Failure::new(Reason::RuleUnusable, Some(detail), message)
}

/// **이 기계에서 돌릴 룰**을 연다 — [`open_local`] 에 더해 지금 OS 가 그 룰의 `platforms` 에 드는지 본다. 이 기계를
/// 검사 · 치료하는 명령이 쓴다: `scan` · `run`(메뉴의 검사 · 치료 · 모두 검사 · 찾은 것 모두 치료하기 포함) ·
/// `verify` · `apply` 와 `resume` 의 `--plugin` · `collect --plugin`.
///
/// 다른 OS 의 룰은 이 기계에서 경로가 펴지지 않아 없는 뿌리가 되거나(점검 0 · 탐지 6) 우연히 같은 경로를 걸어
/// 실제로 치료한다 — 어느 쪽이든 그 룰의 판정이 아니다(1.37.0 까지). 그래서 검사 · 치료를 시작하기 전에 사용법
/// 오류(4)로 멈춘다. `platforms` 가 비어 있어도 같다 — 돌릴 OS 를 적지 않은 룰이다. 룰을 연 뒤의 자리라 관리자가
/// 아니면 권한 문(5)이 먼저다(데이터 룰 · `min_core` 와 같다).
///
/// **이 문 밖**: `evaluate` · `plan` 은 다른 기계(다른 OS)의 스냅샷을 읽는 길이라 [`open_local`] 그대로다. 작성자
/// 도구(`plugin lint` · `plugin verify`)와 라이브러리 평가(`remedy_core::pipeline`)도 OS 를 가리지 않는다 — 한 OS
/// 에서 모든 룰을 재는 검사(CI 의 전체 lint · 서명 확인 · `xtask g1` · `exam`)가 그 길을 쓴다.
pub(crate) fn open_here(path: &str, anchor: Option<&str>) -> Result<Rule, Failure> {
    let rule = open_local(path, anchor)?;
    let here = this_platform();
    if !rule.manifest.platforms.contains(&here) {
        let os = here.id();
        return Err(unusable(
            "other_os",
            ui().lang.pick(
                format!(
                    "이 룰의 platforms 에 이 기계의 OS({os})가 없어 돌리지 않습니다 — {os} 용 룰을 쓰십시오: {path}"
                ),
                format!(
                    "This rule's platforms do not include this machine's OS ({os}), so it does not run here — \
                     use a rule made for {os}: {path}"
                ),
            ),
        ));
    }
    Ok(rule)
}

/// 지금 OS — 엔진은 Windows 와 리눅스에서 돈다(수집 범위를 짓는 `remedy_core::pipeline` 과 같은 규칙).
fn this_platform() -> Platform {
    if cfg!(windows) {
        Platform::Windows
    } else {
        Platform::Linux
    }
}

/// `scan` · `run` 의 갈림길 — [`route`] 의 답.
pub(crate) enum Route {
    /// 네트워크 점검 룰 — 이 기계를 만지지 않으므로 관리자 문을 지나지 않고 동반 프로그램에 맡긴다.
    Net,
    /// 이 기계를 보는 룰. 읽지 못하는 것도 여기다 — 그 까닭은 명령 자신이 지금까지처럼 말한다(4).
    Local,
    /// 관리자 문보다 먼저 까닭을 말하고 멈춘다 — 배포 빌드에서 서명 확인이 받지 않은 룰(종료 5), `--plugin` 을 두 번
    /// 준 호출(종료 4 · [`plugin_once`]), 앵커 박힌 빌드에 준 `--public-key`(종료 4 · [`anchor_only`]).
    Refused(Failure),
}

/// `--plugin` 이 둘 이상인 호출은 어느 룰인지 고르지 않는다 — 사용법 오류(4 · 해석과 같은 문장). 값은 `--` 로 시작할
/// 수 없으므로(`parse_args`) `--plugin` 낱말은 늘 옵션 이름이고, 여기서 거절하는 호출은 해석도 거절한다.
pub(crate) fn plugin_once(raw: &[String]) -> Result<(), Failure> {
    if raw.iter().filter(|w| *w == "--plugin").count() > 1 {
        return Err(Failure::new(
            Reason::BadArguments,
            Some("plugin_twice"),
            crate::plugin_twice(),
        ));
    }
    Ok(())
}

/// **앵커가 박힌 빌드는 신뢰 뿌리가 하나다** — `scan` · `run`(이 기계 · 네트워크 점검 모두) · `verify` · `plan` 에 준
/// `--public-key` 는 받지 않는다(사용법 오류 4). 1.37.0 까지 그 넷은 그 키로 상태 폴더의 폐기 · 허용 목록을 확인해,
/// 다른 키로 서명한 허용 목록이 그 키와 함께 면제로 통했다(룰 폴더는 그때도 박힌 앵커로만 확인했다).
///
/// 자리는 [`plugin_once`] 와 같다 — 갈래 머리라 권한 문 · 무결성 문 · 룰 폴더 서명 확인 · 재평가 예약 지우기보다 앞이고,
/// 관리자가 아니어도 4 다. 원시 낱말을 본다: 값은 `--` 로 시작할 수 없으므로 `--public-key` 낱말은 늘 옵션 이름이다.
/// 앵커가 없는 개발 빌드는 그대로다(그 키로 목록을 확인한다). 신뢰 명령(`plugin` · `revocation` · `allowlist` 의
/// `verify` · `import`)은 이 문을 지나지 않는다 — 묻거나 들이는 자리라 다른 공개키를 줄 수 있다. `anchor` 는 빌드에
/// 박힌 앵커(`EMBEDDED_ANCHOR`)이고 있는지만 본다.
pub(crate) fn anchor_only(raw: &[String], anchor: Option<&str>) -> Result<(), Failure> {
    if !raw.iter().any(|w| w == "--public-key") {
        return Ok(());
    }
    if anchor.is_none() && !anchored_for_test() {
        return Ok(());
    }
    Err(Failure::new(
        Reason::BadArguments,
        Some("public_key_refused"),
        ui().lang.t(
            "--public-key 옵션은 이 명령에서 받지 않습니다 — 이 프로그램은 룰과 폐기 · 허용 목록의 서명을 박힌 \
             신뢰 앵커로만 확인합니다. --public-key 옵션을 빼고 다시 부르십시오",
            "--public-key is not accepted by this command — this program checks the signatures of rules and of \
             the revocation and allow lists only with its built-in trust anchor. Run again without --public-key",
        ),
    ))
}

/// 시험용 되돌림 — **배포되는 바이너리에는 없다**(`debug_assertions` 가 꺼진 빌드에서 컴파일되지 않는다 —
/// `elevation_override` · `net::dev_anchor` 와 같은 장치다).
///
/// 통합 시험이 짓는 바이너리에는 앵커가 박혀 있지 않다. 그 빌드로 *앵커 박힌 빌드는 `--public-key` 를 4 로 거절한다*
/// 를 실행 파일 끝에서 재려면 그 판단 하나를 바꿀 자리가 있어야 한다 — `REMEDY_TEST_ANCHORED=yes` 이면 [`anchor_only`]
/// 가 앵커 박힌 빌드처럼 판단한다. 바뀌는 것은 그 판단뿐이다: 룰 폴더 · 목록의 서명 확인과 그 키는 그대로다.
#[cfg(debug_assertions)]
fn anchored_for_test() -> bool {
    if !std::env::var("REMEDY_TEST_ANCHORED").is_ok_and(|v| v == "yes") {
        return false;
    }
    // 조용히 지나가지 않는다 — 무엇이 이 거절을 냈는지 남는다.
    errln!(
        "{}",
        ui().lang.t(
            "알림: REMEDY_TEST_ANCHORED 가 앵커 박힌 빌드처럼 --public-key 옵션을 거절하게 했습니다 (개발 빌드 전용)",
            "Notice: REMEDY_TEST_ANCHORED made this build refuse --public-key as an anchored build does \
             (development builds only)"
        )
    );
    true
}

#[cfg(not(debug_assertions))]
fn anchored_for_test() -> bool {
    false
}

/// 이 호출의 `--plugin` 이 네트워크 점검 룰인가 — `scan` · `run` 의 갈림길이다.
///
/// 인자 전체가 해석되지 않아도 룰이 무엇인지는 안다 — 하나뿐인 `--plugin <값>` 을 읽는다. 해석 실패로 `Local` 을
/// 돌려주면 인자가 틀린 네트워크 점검이 관리자 문(5)으로 떨어지고, 고칠 것을 말하는 해석 오류(4)가 가려진다.
/// **`--plugin` 이 둘 이상이면 어느 룰인지 고르지 않고 `Refused`(4)다** — `Local` 로 보내면 관리자가 아닌 호출이 권한
/// 문(5)에서 멈춰 같은 원칙이 깨진다. 앵커 박힌 빌드에 준 `--public-key` 도 그 자리에서 `Refused`(4)다([`anchor_only`]
/// — 네트워크 점검 룰이어도 · 서명 확인보다 먼저). 박힌 빌드는 서명을 확인한 바이트로 가른다 — 받지 않은 룰은 권한이
/// 모자란 것으로 읽히지 않게 관리자 문 앞에서 그 까닭을 말한다. 조용히 읽는다(주의 줄은 명령이 찍는다).
pub(crate) fn route(raw: &[String], anchor: Option<&str>) -> Route {
    if let Err(f) = plugin_once(raw).and_then(|()| anchor_only(raw, anchor)) {
        return Route::Refused(f);
    }
    let Some(plugin) = raw
        .windows(2)
        .find(|w| w[0] == "--plugin")
        .map(|w| w[1].as_str())
    else {
        return Route::Local;
    };
    let text = match anchor {
        None => match std::fs::read_to_string(plugin) {
            Ok(t) => t,
            Err(_) => return Route::Local,
        },
        Some(b64) => match open_signed(plugin, b64) {
            Ok((_, text)) => text,
            Err(Shut::Unusable(_)) => return Route::Local,
            Err(shut) => return Route::Refused(refuse(shut)),
        },
    };
    match serde_yaml_ng::from_str::<PluginManifest>(&text) {
        Ok(m) if m.network.is_some() => Route::Net,
        _ => Route::Local,
    }
}

/// 재부팅 뒤 검사에 실을 수 있는 룰인가 — 박힌 빌드는 **서명을 확인한 룰 폴더만** 싣는다(받지 않을 폴더를 예약하면
/// 재부팅 뒤 검사가 종료 5 로 끝나고 기록도 남지 않는다). 개발 빌드는 지금처럼 묻지 않는다. 화면에 적지 않는다 —
/// 까닭은 부르는 쪽이 예약 안내에 싣는다.
pub(crate) fn schedulable(path: &str, anchor: Option<&str>) -> Result<(), String> {
    let Some(b64) = anchor else {
        return Ok(());
    };
    match open_signed(path, b64) {
        Ok(_) => Ok(()),
        Err(Shut::Unusable(f)) => Err(f.message),
        Err(Shut::Refused { why, folder }) => Err(why.short(ui().lang, &folder)),
    }
}

/// 표시 전용으로 `plugin.yaml` 을 다시 읽는다 — 고르는 화면의 이름 · 묶음 · 차례 · 줄 켜기만 정한다. **무엇을 돌릴지는
/// 정하지 않는다**: 실행은 [`open_rule`] 이 (박힌 빌드는 서명을 확인한 바이트로) 다시 정한다. 조용히 읽는다(주의 줄은
/// 실행이 찍는다). 못 읽으면 `None`.
pub(crate) fn peek(path: &Path) -> Option<PluginManifest> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_yaml_ng::from_str(&text).ok()
}

/// 박힌 빌드가 룰 폴더를 열지 못한 까닭.
enum Shut {
    /// 준 파일을 읽을 수 없다 — 지금처럼 종료 4(`rule_unusable` · 원인은 그 자리가 단다).
    Unusable(Failure),
    /// 서명 사슬이 받지 않았다 — 종료 5. `folder` 는 화면에 적을 그 룰 폴더다.
    Refused { why: Unusable, folder: PathBuf },
}

/// [`Shut`] 을 실패로 — 받지 않은 것이면 어긋난 자리를 `--verbose` 화면과 회차 로그에 적고 까닭 한 문장으로 멈춘다.
fn refuse(s: Shut) -> Failure {
    match s {
        Shut::Unusable(f) => f,
        Shut::Refused { why, folder } => {
            if let Some(d) = why.detail() {
                let line = format!("  {d}");
                if ui().verbose {
                    errln!("{line}");
                } else {
                    crate::tee::log_only(|| errln!("{line}"));
                }
            }
            Failure::new(
                Reason::RuleSignatureRefused,
                Some(why.word()),
                why.reason(ui().lang, &folder),
            )
        }
    }
}

/// `path`(그 룰의 `plugin.yaml`)의 폴더를 박힌 앵커로 확인하고, 확인한 바이트의 `plugin.yaml` 글과 그 폴더를 돌려준다.
fn open_signed(path: &str, b64: &str) -> Result<(remedy_trust::SignedDir, String), Shut> {
    // 없는 입력 파일은 지금처럼 4 다 — 서명을 묻기 전에 가른다.
    let meta = std::fs::metadata(path)
        .map_err(|e| Shut::Unusable(unusable("not_found", format!("{path}: {e}"))))?;
    if !meta.is_file() {
        return Err(Shut::Unusable(unusable(
            "not_found",
            format!("{path}: {}", ui().lang.t("파일이 아닙니다", "not a file")),
        )));
    }
    let p = Path::new(path);
    let folder = rule_folder(p);
    let shown = std::path::absolute(&folder).unwrap_or_else(|_| folder.clone());
    let signed = open_dir(&folder, Some(b64)).map_err(|why| Shut::Refused {
        why,
        folder: shown.clone(),
    })?;
    let Some(bytes) = p
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| signed.file(n))
    else {
        return Err(Shut::Refused {
            why: Unusable::Tampered(ui().lang.pick(
                format!("{path}: 서명 목록에 없는 파일입니다"),
                format!("{path}: the file is not in the signed file list"),
            )),
            folder: shown,
        });
    };
    let text = std::str::from_utf8(bytes)
        .map_err(|e| Shut::Unusable(unusable("manifest_invalid", format!("{path}: {e}"))))?
        .to_string();
    Ok((signed, text))
}

/// 룰 파일이 놓인 폴더 — 이름만 준 파일이면 지금 폴더다.
fn rule_folder(plugin: &Path) -> PathBuf {
    match plugin.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// 서명을 확인한 폴더의 `rules/<이름>.yar` — [`load_rules`] 와 같은 집합(직계 · 확장자 대소문자 무시) · 같은 이름 · 같은
/// 차례(이름순 — 같은 폴더 안에서 경로의 이름순과 UTF-8 바이트 순서가 같다)다.
fn signed_rules(
    signed: &remedy_trust::SignedDir,
    path: &str,
) -> Result<Vec<(String, String)>, Failure> {
    let folder = rule_folder(Path::new(path));
    let mut out = Vec::new();
    for (key, bytes) in signed.files() {
        let Some(name) = key.strip_prefix("rules/") else {
            continue;
        };
        if name.contains('/') || !is_yar(Path::new(name)) {
            continue;
        }
        let text = std::str::from_utf8(bytes).map_err(|e| {
            unusable(
                "rule_files_unreadable",
                format!("{}: {e}", folder.join(key).display()),
            )
        })?;
        out.push((key.clone(), text.to_string()));
    }
    Ok(out)
}

fn is_yar(p: &Path) -> bool {
    p.extension()
        .and_then(|x| x.to_str())
        .is_some_and(|x| x.eq_ignore_ascii_case("yar"))
}

/// 디스크에서 `plugin.yaml` 을 읽는다 — 앵커가 없는 빌드의 길이다. 신원 재료(부른 경로의 파일 이름과 읽은 글의
/// sha256)도 함께 낸다 — 다시 읽지 않는다. **이 모듈 밖에서 부르지 않는다**(모듈 문서).
fn load_manifest(path: &str) -> Result<(PluginManifest, Origin), Failure> {
    let text =
        std::fs::read_to_string(path).map_err(|e| unusable("not_found", format!("{path}: {e}")))?;
    let manifest = parse_manifest(path, &text)?;
    let name = Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string());
    let origin = Origin::Disk {
        name,
        sha256: remedy_trust::sha256_hex(text.as_bytes()),
    };
    Ok((manifest, origin))
}

/// `plugin.yaml` 의 글을 해석하고 의미 검사를 한다 — 두 빌드가 같은 코드를 쓴다.
fn parse_manifest(path: &str, text: &str) -> Result<PluginManifest, Failure> {
    let lang = ui().lang;
    let m: PluginManifest = serde_yaml_ng::from_str(text).map_err(|e| {
        // 틀린 술어를 이름으로 짚는다 — serde 의 문구만으로는 모르는 연산자가 보이지 않는다.
        let hints: Vec<String> = remedy_sdk::lint::schema_hints(text)
            .iter()
            .map(|h| h.get(lang).to_string())
            .collect();
        // 새 엔진의 칸을 쓴 룰은 모르는 칸으로 해석이 실패한다 — 그래도 받는 쪽이 할 일은 엔진을 올리는 것이다.
        let why = if declared_min_core(text).is_some_and(|v| wants_newer_engine(&v)) {
            "engine_too_old"
        } else {
            "manifest_invalid"
        };
        unusable(
            why,
            if hints.is_empty() {
                format!("{path}: {e}")
            } else {
                format!("{path}: {e}\n  {}", hints.join("\n  "))
            },
        )
    })?;

    // 스키마는 통과했지만 의미가 어긋난 것들. 여기서 막지 않으면 결과가 조용히
    // 비어 있고, 작성자는 룰이 안 맞는 이유를 찾느라 시간을 버린다.
    let issues = remedy_sdk::validate(&m);
    let blocking = issues.iter().filter(|i| i.available_in.is_none()).count();
    for i in &issues {
        errln!("  {} {}", lang.t("주의", "Note"), i.render(lang));
    }
    if blocking > 0 {
        // 받는 쪽이 할 일이 다르다 — 엔진이 낮으면 엔진을 올리고, 아니면 룰을 고친다.
        let why = if wants_newer_engine(&m.min_core) {
            "engine_too_old"
        } else {
            "manifest_invalid"
        };
        return Err(unusable(
            why,
            lang.pick(
                format!("매니페스트에 문제 {blocking}건"),
                format!("{blocking} problem(s) in the manifest"),
            ),
        ));
    }
    Ok(m)
}

/// 해석에 실패한 매니페스트에서 `min_core` 만 꺼낸다(글이 아니거나 없으면 `None`).
fn declared_min_core(text: &str) -> Option<String> {
    let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(text).ok()?;
    v.get("min_core")?.as_str().map(str::to_string)
}

/// 룰의 `min_core` 가 이 엔진보다 높은가 — 의미 검사(`remedy_sdk::validate` 의 `check_min_core`)와 같은 꼴(`주.부.수`
/// 세 자리 수)로 견준다. 읽지 못하는 값은 높지 않다(그 값은 '버전으로 읽지 못했다' 는 룰의 결함이다).
fn wants_newer_engine(min_core: &str) -> bool {
    fn three(v: &str) -> Option<(u64, u64, u64)> {
        let mut it = v.split('.');
        let v = (
            it.next()?.parse().ok()?,
            it.next()?.parse().ok()?,
            it.next()?.parse().ok()?,
        );
        it.next().is_none().then_some(v)
    }
    matches!(
        (three(min_core), three(env!("CARGO_PKG_VERSION"))),
        (Some(want), Some(have)) if want > have
    )
}

/// 플러그인 옆의 `rules/*.yar` 을 디스크에서 읽는다 — 앵커가 없는 빌드의 길이다. **이 모듈 밖에서 부르지 않는다.**
///
/// 이름은 **플러그인 디렉터리 기준 상대 경로**다. 룰이 `rules/x.yar:name` 으로
/// 참조하므로 그 표기와 같아야 한다 — 절대 경로로 담으면 같은 플러그인이
/// 기계마다 다른 이름을 갖게 되고, 참조가 통째로 어긋난다.
fn load_rules(plugin_path: &str) -> Result<Vec<(String, String)>, Failure> {
    let dir = Path::new(plugin_path)
        .parent()
        .map(|p| p.join("rules"))
        .unwrap_or_else(|| PathBuf::from("rules"));
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut entries: Vec<_> = std::fs::read_dir(&dir)
        .map_err(|e| unusable("rule_files_unreadable", format!("{}: {e}", dir.display())))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| is_yar(p))
        .collect();
    // 이름 순으로 고정한다. 순서가 흔들리면 같은 플러그인이 실행마다 다른
    // 컴파일 오류 순서를 낸다.
    entries.sort();
    for path in entries {
        let name = format!(
            "rules/{}",
            path.file_name().unwrap_or_default().to_string_lossy()
        );
        let text = std::fs::read_to_string(&path)
            .map_err(|e| unusable("rule_files_unreadable", format!("{}: {e}", path.display())))?;
        out.push((name, text));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Code;

    /// 실행 파일 하나와 그 옆의 자리들.
    fn lab(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join("remedy-cli-discover").join(name);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("작업 디렉터리");
        d
    }

    fn touch(p: &Path) {
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).expect("상위");
        }
        std::fs::write(p, "schema_version: 1\n").expect("파일");
    }

    /// 룰 버전은 `plugins/RULES-VERSION` 의 꼴이 맞을 때만 — 없거나 · 틀리거나 · 크거나 · 폴더면 적지 않는다.
    /// 룰 폴더로 세지도 않는다(폴더가 아니다).
    #[test]
    fn the_rules_version_is_read_only_when_it_is_a_small_well_formed_file() {
        let d = lab("rules-version");
        let exe = d.join("remedy.exe");
        let file = d.join("plugins").join(remedy_sdk::rules_version::FILE);
        assert_eq!(rules_version(&exe), None);
        touch(&d.join("plugins").join("alpha").join("plugin.yaml"));
        std::fs::write(&file, "2026.11.15\r\n").expect("룰 버전");
        assert_eq!(rules_version(&exe).as_deref(), Some("2026.11.15"));
        assert_eq!(beside(&exe).len(), 1, "룰 버전 파일을 룰로 셌다");
        std::fs::write(&file, "1.20.0\n").expect("틀린 꼴");
        assert_eq!(rules_version(&exe), None);
        std::fs::write(&file, format!("2026.11.15{}", " ".repeat(80))).expect("큰 파일");
        assert_eq!(rules_version(&exe), None);
        std::fs::remove_file(&file).expect("지움");
        std::fs::create_dir_all(&file).expect("같은 이름의 폴더");
        assert_eq!(rules_version(&exe), None);
    }

    #[test]
    fn nothing_beside_the_binary_is_not_an_error() {
        // 치료할 것을 못 찾은 것과 실패는 다르다. 빈 목록이 그 사실이다.
        let d = lab("empty");
        assert_eq!(beside(&d.join("remedy.exe")), Vec::new());
    }

    #[test]
    fn a_plugin_next_to_the_binary_is_found() {
        let d = lab("flat");
        touch(&d.join("plugin.yaml"));
        let got = beside(&d.join("remedy.exe"));
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].dir, d);
        assert_eq!(got[0].path, d.join("plugin.yaml"));
    }

    #[test]
    fn plugins_in_their_own_folders_are_found_in_name_order() {
        // **차례가 고정이라야 사람이 고른 번호가 뜻을 갖는다.**
        let d = lab("nested");
        touch(&d.join("plugins").join("zeta").join("plugin.yaml"));
        touch(&d.join("plugins").join("alpha").join("plugin.yaml"));
        touch(&d.join("plugins").join("mid").join("plugin.yaml"));
        let got = beside(&d.join("remedy.exe"));
        let names: Vec<String> = got
            .iter()
            .map(|f| f.dir.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert_eq!(names, vec!["alpha", "mid", "zeta"], "{got:?}");
    }

    #[test]
    fn the_menu_groups_rules_by_what_they_do_and_keeps_name_order_within() {
        // **하는 일로 묶는다**(1.16.0) — 악성코드 탐지 · 제거 → 취약점 점검 → 원격. 이름순 하나일 때는 `a-…` 로
        // 시작하는 취약점 점검이 치료보다 앞에 끼었다. 묶음 안은 이름순 그대로다(안정 정렬).
        let d = lab("groups");
        let head = "schema_version: 1\nversion: 0.1.0\nmin_core: \"1.4.0\"\nplatforms: [linux]\n\
                    name: { ko: \"x\", en: \"x\" }\n";
        let put = |name: &str, tail: &str| {
            let p = d.join("plugins").join(name).join("plugin.yaml");
            std::fs::create_dir_all(p.parent().unwrap()).expect("폴더");
            std::fs::write(&p, format!("{head}id: {name}\n{tail}")).expect("파일");
        };
        let local = "scan_roots: [\"/etc\"]\nsubjects: [file]\ndetect: []\n";
        put(
            "a-remote",
            "kind: check\nnetwork: url\nscan_roots: []\nsubjects: []\ndetect: []\n",
        );
        put("b-vuln", &format!("kind: check\n{local}"));
        put("c-detect", local);
        put("d-clean", local);
        put("e-vuln", &format!("kind: check\n{local}"));
        let mut got = beside(&d.join("remedy.exe"));
        let groups: Vec<u8> = got.iter().map(|f| menu_facts(&f.path).0).collect();
        assert_eq!(
            groups,
            vec![2, 1, 0, 0, 1],
            "매니페스트를 읽어 묶음을 가른다: {got:?}"
        );
        in_menu_order(&mut got);
        let names: Vec<String> = got
            .iter()
            .map(|f| f.dir.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert_eq!(
            names,
            vec!["c-detect", "d-clean", "b-vuln", "e-vuln", "a-remote"],
            "{got:?}"
        );
    }

    /// **새로 추가된 항목이 먼저**(코어 1.25.0) — 꾸러미의 가장 새 `added` 부터 사흘 안의 룰이 가장 새 날부터 서고,
    /// 그 밖은 지금처럼 하는 일 묶음 · 이름순이다. 날이 같으면 묶음 · 이름순이다. 사흘 밖 · 날이 없는 룰 ·
    /// 틀린 날은 새 항목이 아니다.
    #[test]
    fn recently_added_rules_come_first_newest_first() {
        let d = lab("recent");
        let head = "schema_version: 1\nversion: 0.1.0\nmin_core: \"1.25.0\"\nplatforms: [linux]\n\
                    name: { ko: \"x\", en: \"x\" }\nscan_roots: [\"/etc\"]\nsubjects: [file]\ndetect: []\n";
        let put = |name: &str, tail: &str| {
            let p = d.join("plugins").join(name).join("plugin.yaml");
            std::fs::create_dir_all(p.parent().unwrap()).expect("폴더");
            std::fs::write(&p, format!("{head}id: {name}\n{tail}")).expect("파일");
        };
        put("a-old-vuln", "kind: check\nadded: \"2026-11-13\"\n");
        put("b-detect", "");
        put("c-new-vuln", "kind: check\nadded: \"2026-11-19\"\n");
        put("d-yesterday-detect", "added: \"2026-11-18\"\n");
        put("e-edge-vuln", "kind: check\nadded: \"2026-11-17\"\n");
        put("f-bad-date", "kind: check\nadded: \"2026-11-31\"\n");
        put("g-same-day-detect", "added: \"2026-11-19\"\n");
        let mut got = beside(&d.join("remedy.exe"));
        in_menu_order(&mut got);
        let names: Vec<String> = got
            .iter()
            .map(|f| f.dir.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert_eq!(
            names,
            vec![
                "g-same-day-detect",
                "c-new-vuln",
                "d-yesterday-detect",
                "e-edge-vuln",
                "b-detect",
                "a-old-vuln",
                "f-bad-date",
            ],
            "{got:?}"
        );
    }

    #[test]
    fn the_search_does_not_go_deeper_than_one_level() {
        // 깊이 뒤질수록 "옆에 놓기만 하면 된다" 는 자리가 넓어진다.
        let d = lab("deep");
        touch(&d.join("plugins").join("a").join("b").join("plugin.yaml"));
        assert_eq!(beside(&d.join("remedy.exe")), Vec::new());
    }

    #[test]
    fn a_directory_named_plugin_yaml_is_not_a_plugin() {
        // `is_file` 이 아니라 존재만 보면 폴더가 플러그인으로 잡힌다.
        let d = lab("dirnamed");
        std::fs::create_dir_all(d.join("plugin.yaml")).expect("폴더");
        assert_eq!(beside(&d.join("remedy.exe")), Vec::new());
    }

    #[test]
    fn without_an_anchor_nothing_is_usable() {
        // **이 빌드의 지금 상태다.** 앵커를 주는 자리가 저장소 어디에도 없다
        // (`option_env!("REMEDY_TRUST_ANCHOR")` 의 값이 비어 있다). 그때 찾은
        // 것을 그냥 쓰면 검증 없는 자동 탐색이 제품에 들어간다.
        let d = lab("noanchor");
        touch(&d.join("plugin.yaml"));
        assert_eq!(usable(&d, None), Err(Unusable::NoAnchor));
    }

    #[test]
    fn an_unsigned_bundle_says_it_is_unsigned_not_that_it_failed() {
        // 받는 사람이 원인을 찾는 데 시간을 쓰지 않게, 없는 것과 틀린 것을 나눈다.
        let d = lab("unsigned");
        touch(&d.join("plugin.yaml"));
        // 형식이 맞는 앵커라야 그다음 고리까지 간다. 실제 릴리스 키가 아니라
        // 이 시험을 위해 만든 것이다.
        let anchor = remedy_trust::Anchor::from_base64(TEST_ANCHOR_B64);
        assert!(anchor.is_ok(), "시험용 앵커가 형식에 맞지 않다: {anchor:?}");
        match usable(&d, Some(TEST_ANCHOR_B64)) {
            Err(Unusable::NotSigned(what)) => {
                assert!(what.contains(remedy_trust::MANIFEST_NAME), "{what}")
            }
            other => panic!("서명 없음으로 보고하지 않았다: {other:?}"),
        }
    }

    /// 형식만 맞는 시험용 minisign 공개키. **릴리스 키가 아니다** — 이것으로
    /// 서명된 것은 없으므로 검증은 언제나 실패한다. 여기서 재는 것은 *"앵커가
    /// 있을 때 그다음 고리까지 가는가"* 뿐이다.
    const TEST_ANCHOR_B64: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";

    // ── 룰을 읽는 문(`open_rule`) — 시험이 만든 일회용 키로 서명한 룰 폴더 ──────────────────────
    //
    // 박힌 앵커 자리에 일회용 키의 공개키를 준다. 시험 빌드에는 앵커가 박혀 있지 않으므로(`guided.rs` 시험 머리)
    // 두 갈래를 함수로 직접 부른다 — 박힌 빌드의 갈래(`Some`)와 개발 빌드의 갈래(`None`).

    use minisign::KeyPair;

    const LOCAL: &str = "schema_version: 1\nid: demo\nversion: 1.0.0\nmin_core: '1.0.0'\n\
                         platforms: [windows, linux]\nname: { ko: '데모', en: 'demo' }\n\
                         scan_roots: ['/opt/remedy-demo']\nsubjects: [file]\ndetect:\n  - id: j\n    subject: file\n    \
                         where:\n      - { field: path, op: ends_with, value: '.evil' }\nverdict:\n  \
                         require: 'j'\n";

    const NETWORK: &str = "schema_version: 1\nid: demo-net\nversion: 1.0.0\nmin_core: '1.4.0'\n\
                           platforms: [windows, linux]\nname: { ko: '원격 점검', en: 'remote check' }\n\
                           kind: check\nnetwork: url\nscan_roots: []\nsubjects: []\ndetect: []\n";

    /// `<이름>/plugins/demo/` 에 룰 폴더를 짓고 그 `plugin.yaml` 경로를 돌려준다 — 직계 `.yar` 둘(이름순과 확장자
    /// 대소문자를 함께 본다) · 하위 폴더의 `.yar` 하나 · 룰이 아닌 파일 하나.
    fn put_rule(name: &str, manifest: &str) -> PathBuf {
        let d = lab(name).join("plugins").join("demo");
        let rules = d.join("rules");
        std::fs::create_dir_all(rules.join("sub")).expect("폴더");
        std::fs::write(d.join("plugin.yaml"), manifest).expect("plugin.yaml");
        std::fs::write(rules.join("b.yar"), "rule b { condition: false }\n").expect("룰");
        std::fs::write(rules.join("A.YAR"), "rule a { condition: false }\n").expect("룰");
        std::fs::write(
            rules.join("sub").join("x.yar"),
            "rule x { condition: false }\n",
        )
        .expect("하위 폴더의 룰");
        std::fs::write(rules.join("notes.txt"), "not a rule\n").expect("룰이 아닌 파일");
        d.join("plugin.yaml")
    }

    /// 폴더를 통째로 서명한다 — 서명 도구(`cargo xtask sign`)와 같은 형식이다(`tests/net_launch.rs` 의 `sign`).
    fn sign(plugin: &Path, kp: &KeyPair) {
        let dir = plugin.parent().expect("룰 폴더");
        let manifest = remedy_trust::Manifest::render(&remedy_trust::collect(dir).expect("트리"));
        let comment = remedy_trust::TrustedComment::render("demo", "1.0.0", "2026-11-30T00:00:00Z");
        let sig = minisign::sign(
            Some(&kp.pk),
            &kp.sk,
            manifest.as_bytes(),
            Some(&comment),
            Some("remedy plugin signature"),
        )
        .expect("서명");
        std::fs::write(dir.join(remedy_trust::MANIFEST_NAME), manifest).expect("매니페스트");
        std::fs::write(dir.join(remedy_trust::SIGNATURE_NAME), sig.to_string()).expect("서명 파일");
    }

    /// 공개키의 base64 한 줄 — 배포 빌드에 박는 값과 같은 꼴이다.
    fn anchor(kp: &KeyPair) -> String {
        let boxed = kp.pk.to_box().expect("공개키 상자").to_string();
        boxed.lines().nth(1).expect("공개키 줄").trim().to_string()
    }

    fn keypair() -> KeyPair {
        KeyPair::generate_unencrypted_keypair().expect("키쌍")
    }

    fn s(p: &Path) -> String {
        p.to_string_lossy().to_string()
    }

    fn ok<T>(r: Result<T, Failure>) -> T {
        r.unwrap_or_else(|f| panic!("실패: {}", f.message))
    }

    fn append(p: &Path, tail: &str) {
        let mut text = std::fs::read_to_string(p).expect("읽기");
        text.push_str(tail);
        std::fs::write(p, text).expect("고쳐 쓰기");
    }

    /// 화면에 적히는 그 룰 폴더 — [`open_signed`] 와 같게 절대 경로다.
    fn shown(plugin: &Path) -> PathBuf {
        std::path::absolute(plugin.parent().expect("룰 폴더")).expect("절대 경로")
    }

    /// 두 문의 판정을 같은 말로 — 받음 · 서명 없음 · 서명과 다름(그 밖은 그대로 적어 시험이 실패하게 둔다).
    fn of_usable(r: Result<(), Unusable>) -> String {
        match r {
            Ok(()) => "ok".into(),
            Err(Unusable::NotSigned(_)) => "not-signed".into(),
            Err(Unusable::Tampered(_)) => "tampered".into(),
            Err(other) => format!("{other:?}"),
        }
    }

    fn of_open(r: Result<Rule, Failure>, plugin: &Path) -> String {
        let lang = ui().lang;
        match r {
            Ok(_) => "ok".into(),
            Err(f) if f.code() != Code::GuardStop => {
                format!("종료 {}: {}", f.code().code(), f.message)
            }
            Err(f)
                if f.message == Unusable::NotSigned(String::new()).reason(lang, &shown(plugin)) =>
            {
                "not-signed".into()
            }
            Err(f)
                if f.message == Unusable::Tampered(String::new()).reason(lang, &shown(plugin)) =>
            {
                "tampered".into()
            }
            Err(f) => f.message,
        }
    }

    /// 같은 판정을 두 문에 대 볼 룰 폴더들 — (이름, `plugin.yaml`, 박힌 앵커, 기대하는 판정).
    fn fixtures(prefix: &str) -> Vec<(&'static str, PathBuf, String, &'static str)> {
        let kp = keypair();
        let key = anchor(&kp);
        let signed = |name: &str| {
            let p = put_rule(&format!("{prefix}-{name}"), LOCAL);
            sign(&p, &kp);
            p
        };
        let ok_dir = signed("signed");
        let unsigned = put_rule(&format!("{prefix}-unsigned"), LOCAL);
        let yaml = signed("yaml");
        append(&yaml, "# changed after signing\n");
        let yar = signed("yar");
        append(
            &yar.parent().unwrap().join("rules").join("b.yar"),
            "// changed\n",
        );
        let added = signed("added");
        std::fs::write(
            added.parent().unwrap().join("rules").join("c.yar"),
            "rule c { condition: false }\n",
        )
        .expect("더한 파일");
        let other = put_rule(&format!("{prefix}-other-key"), LOCAL);
        sign(&other, &keypair());
        vec![
            ("서명됨", ok_dir, key.clone(), "ok"),
            ("서명 없음", unsigned, key.clone(), "not-signed"),
            ("plugin.yaml 바뀜", yaml, key.clone(), "tampered"),
            ("yar 바뀜", yar, key.clone(), "tampered"),
            ("파일 더해짐", added, key.clone(), "tampered"),
            ("다른 키", other, key, "tampered"),
        ]
    }

    /// 박힌 빌드 — 서명한 룰 폴더는 열리고, 꺼낸 룰은 디스크에서 읽던 것과 같은 집합 · 이름 · 차례 · 글이다(하위 폴더의
    /// `.yar` 과 룰이 아닌 파일은 빠진다).
    #[test]
    fn a_signed_rule_folder_opens_with_the_same_rules_as_before() {
        let plugin = put_rule("open-signed", LOCAL);
        let kp = keypair();
        sign(&plugin, &kp);
        let rule = ok(open_rule(&s(&plugin), Some(&anchor(&kp))));
        assert_eq!(rule.manifest.id, "demo");
        assert_eq!(rule.manifest.version, "1.0.0");
        let got = ok(rule.rules()).into_owned();
        let names: Vec<&str> = got.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["rules/A.YAR", "rules/b.yar"]);
        assert_eq!(got, ok(load_rules(&s(&plugin))));
    }

    /// 결과 파일 머리의 룰 신원 — 박힌 빌드는 서명을 확인한 `MANIFEST` 바이트의 sha256 과 그 서명 키의 key id 이고,
    /// 개발 빌드는 읽은 룰 파일 · `rules/*.yar`(직계 · 확장자 대소문자 무시)로 지은 목록의 sha256 이며 key id 가 없다.
    /// 기대값은 디스크의 파일과 `minisign` 이 적는 공개키 주석에서 따로 짓는다(엔진의 목록 짓기 · key id 풀기를 쓰지 않는다).
    #[test]
    fn a_rule_carries_its_identity_for_the_result_files() {
        let plugin = put_rule("identity", LOCAL);
        let kp = keypair();
        sign(&plugin, &kp);
        let dir = plugin.parent().expect("룰 폴더");
        let sha = |p: &Path| remedy_trust::sha256_hex(&std::fs::read(p).expect("파일"));
        let pk = kp.pk.to_box().expect("공개키 상자").to_string();
        let key_id = pk
            .lines()
            .next()
            .and_then(|l| l.rsplit(' ').next())
            .expect("공개키 주석의 key id");

        let signed = ok(open_rule(&s(&plugin), Some(&anchor(&kp))));
        let got = signed.identity(&ok(signed.rules()));
        assert_eq!((got.id.as_str(), got.version.as_str()), ("demo", "1.0.0"));
        assert_eq!(
            got.digest,
            format!("sha256:{}", sha(&dir.join(remedy_trust::MANIFEST_NAME)))
        );
        assert_eq!(got.signer.as_deref(), Some(key_id));

        let dev = ok(open_rule(&s(&plugin), None));
        let mine = dev.identity(&ok(dev.rules()));
        let list = format!(
            "# remedy plugin manifest v1\n{}  plugin.yaml\n{}  rules/A.YAR\n{}  rules/b.yar\n",
            sha(&plugin),
            sha(&dir.join("rules").join("A.YAR")),
            sha(&dir.join("rules").join("b.yar"))
        );
        assert_eq!((mine.id.as_str(), mine.version.as_str()), ("demo", "1.0.0"));
        assert_eq!(
            mine.digest,
            format!("sha256:{}", remedy_trust::sha256_hex(list.as_bytes()))
        );
        assert_eq!(mine.signer, None);
    }

    /// 서명이 없거나 내용이 서명과 다른 룰 폴더는 쓰지 않는다 — 종료 5 와 사유 둘 가운데 하나다.
    #[test]
    fn a_rule_folder_is_used_only_as_it_was_signed() {
        for (what, plugin, key, want) in fixtures("fx-open") {
            let r = open_rule(&s(&plugin), Some(&key));
            assert_eq!(of_open(r, &plugin), want, "{what}");
        }
    }

    /// 메뉴의 고르는 화면(`usable`)과 명령줄의 문(`open_rule`)은 같은 폴더에 같은 판정을 낸다.
    #[test]
    fn the_menu_and_the_command_line_judge_a_rule_folder_alike() {
        for (what, plugin, key, want) in fixtures("fx-agree") {
            let menu = of_usable(usable(plugin.parent().unwrap(), Some(&key)));
            let line = of_open(open_rule(&s(&plugin), Some(&key)), &plugin);
            assert_eq!((menu.as_str(), line.as_str()), (want, want), "{what}");
        }
    }

    /// 없는 `--plugin` 파일은 두 빌드 모두 지금처럼 입력 오류(4)다 — 서명을 묻기 전에 가른다.
    #[test]
    fn a_missing_rule_file_is_still_a_usage_error() {
        let missing = s(&lab("open-missing").join("plugin.yaml"));
        let key = anchor(&keypair());
        for anchor in [None, Some(key.as_str())] {
            match open_rule(&missing, anchor) {
                Err(f) => assert_eq!(f.code(), Code::UsageError, "{}", f.message),
                Ok(_) => panic!("없는 파일을 열었다"),
            }
        }
    }

    /// 연 뒤에 디스크가 바뀌어도 룰은 확인한 그대로다 — 해석하는 바이트가 곧 확인한 바이트다.
    #[test]
    fn an_opened_rule_stays_as_it_was_checked() {
        let plugin = put_rule("open-kept", LOCAL);
        let kp = keypair();
        sign(&plugin, &kp);
        let rule = ok(open_rule(&s(&plugin), Some(&anchor(&kp))));
        let before = ok(rule.rules()).into_owned();
        std::fs::write(&plugin, LOCAL.replace("id: demo", "id: other")).expect("고쳐 쓰기");
        std::fs::write(
            plugin.parent().unwrap().join("rules").join("b.yar"),
            "rule b2 { condition: false }\n",
        )
        .expect("고쳐 쓰기");
        assert_eq!(rule.manifest.id, "demo");
        assert_eq!(ok(rule.rules()).into_owned(), before);
    }

    /// 개발 빌드(앵커 없음) — 지금처럼 디스크에서 읽는다. 서명이 없어도 열리고 결과는 옮기기 전의 두 함수와 같다.
    #[test]
    fn without_an_anchor_a_rule_is_read_as_before() {
        let plugin = put_rule("open-dev", LOCAL);
        let rule = ok(open_rule(&s(&plugin), None));
        let m = ok(load_manifest(&s(&plugin))).0;
        assert_eq!(
            serde_json::to_value(&rule.manifest).expect("직렬화"),
            serde_json::to_value(&m).expect("직렬화")
        );
        assert_eq!(ok(rule.rules()).into_owned(), ok(load_rules(&s(&plugin))));
        // 이 기계를 보는 룰의 문도 같다 — 네트워크 점검 룰은 지금처럼 4 로 말한다.
        assert!(open_local(&s(&plugin), None).is_ok());
        let net = put_rule("open-dev-net", NETWORK);
        match open_local(&s(&net), None) {
            Err(f) => assert_eq!(f.code(), Code::UsageError, "{}", f.message),
            Ok(_) => panic!("네트워크 점검 룰을 이 기계의 룰로 열었다"),
        }
    }

    /// **받지 않은 까닭의 상세(`--verbose` · 회차 로그)도 화면 언어다**(목표 remedy_언어통일_콘솔안내 L4 · 2026-12-09)
    /// — 읽지 못한 앵커 · 서명 목록에 없는 파일(서명한 폴더에 있지만 목록 밖인 매니페스트 자신). 시험 빌드의 화면은
    /// 영어다(`ui()` 의 기본 — 언어를 정하는 `main` 을 지나지 않는다). 한국어 글은 바뀌기 전 그대로다(같은 `format!`).
    #[test]
    fn refusal_details_follow_the_screen_language() {
        assert_eq!(ui().lang, Lang::En, "시험 빌드의 화면 언어");
        let plugin = put_rule("detail-lang", LOCAL);
        let kp = keypair();
        sign(&plugin, &kp);
        let dir = plugin.parent().expect("룰 폴더");
        let anchor_detail = match open_dir(dir, Some("not an anchor")) {
            Err(Unusable::Tampered(d)) => d,
            Err(other) => panic!("읽지 못한 앵커를 '서명과 다름' 으로 보고하지 않았다: {other:?}"),
            Ok(_) => panic!("읽지 못한 앵커로 폴더를 열었다"),
        };
        let manifest = dir.join(remedy_trust::MANIFEST_NAME);
        let listed_detail = match open_signed(&s(&manifest), &anchor(&kp)) {
            Err(Shut::Refused {
                why: Unusable::Tampered(d),
                ..
            }) => d,
            Err(Shut::Refused { why, .. }) => panic!("다른 까닭: {why:?}"),
            Err(Shut::Unusable(f)) => panic!("입력 오류로 갈렸다: {f}"),
            Ok(_) => panic!("서명 목록에 없는 파일을 열었다"),
        };
        assert!(
            anchor_detail.starts_with("the trust anchor (public key) could not be read: "),
            "{anchor_detail}"
        );
        assert!(
            listed_detail.ends_with(": the file is not in the signed file list"),
            "{listed_detail}"
        );
        let has_hangul = |t: &str| {
            t.chars().any(|c| {
                matches!(c,
                    '\u{1100}'..='\u{11FF}' | '\u{3130}'..='\u{318F}' | '\u{A960}'..='\u{A97F}'
                    | '\u{AC00}'..='\u{D7A3}' | '\u{D7B0}'..='\u{D7FF}')
            })
        };
        for d in [&anchor_detail, &listed_detail] {
            assert!(
                !has_hangul(&d.replace(&s(dir), "")),
                "영어 화면에 한글이 있다: {d}"
            );
        }
    }

    /// 갈림길 — 박힌 빌드는 서명한 네트워크 점검 룰을 동반 프로그램 쪽으로 보내고, 받지 않는 룰은 관리자 문보다 먼저
    /// 종료 5 와 그 사유로 멈춘다. 없는 파일은 명령이 4 를 말하도록 이 기계 쪽으로 보낸다.
    #[test]
    fn with_an_anchor_the_route_is_decided_by_the_signed_bytes() {
        let kp = keypair();
        let key = anchor(&kp);
        let net = put_rule("route-net", NETWORK);
        sign(&net, &kp);
        let local = put_rule("route-local", LOCAL);
        sign(&local, &kp);
        let unsigned = put_rule("route-unsigned", NETWORK);
        let missing = lab("route-missing").join("plugin.yaml");
        let args = |p: &Path| vec!["--plugin".to_string(), s(p)];
        assert!(matches!(route(&args(&net), Some(&key)), Route::Net));
        assert!(matches!(route(&args(&local), Some(&key)), Route::Local));
        assert!(matches!(route(&args(&missing), Some(&key)), Route::Local));
        match route(&args(&unsigned), Some(&key)) {
            Route::Refused(f) => {
                assert_eq!(f.code(), Code::GuardStop);
                assert_eq!(
                    f.message,
                    Unusable::NotSigned(String::new()).reason(ui().lang, &shown(&unsigned))
                );
            }
            _ => panic!("서명 없는 룰을 멈추지 않았다"),
        }
        // 재부팅 뒤 검사에도 서명을 확인한 룰 폴더만 싣는다.
        assert!(schedulable(&s(&local), Some(&key)).is_ok());
        assert!(schedulable(&s(&unsigned), Some(&key)).is_err());
        assert!(schedulable(&s(&missing), Some(&key)).is_err());
    }

    /// 개발 빌드의 갈림길은 지금 그대로다 — 서명을 보지 않고 `plugin.yaml` 의 `network` 로 가른다.
    #[test]
    fn without_an_anchor_the_route_is_as_before() {
        let net = put_rule("route-dev", NETWORK);
        let local = put_rule("route-dev-local", LOCAL);
        let args = |p: &Path| vec!["--out-dir".to_string(), "x".into(), "--plugin".into(), s(p)];
        assert!(matches!(route(&args(&net), None), Route::Net));
        assert!(matches!(route(&args(&local), None), Route::Local));
        assert!(matches!(
            route(&["--out-dir".to_string()], None),
            Route::Local
        ));
        assert!(schedulable(&s(&net), None).is_ok());
    }

    /// 앵커 박힌 빌드는 `--public-key` 를 갈래 머리에서 4 로 거절한다 — 이 기계의 룰 · 네트워크 점검 룰 · 서명 없는
    /// 룰(서명 확인의 5 보다 먼저) 모두. `verify` · `plan` 갈래가 부르는 검사 함수도 같다. 개발 빌드(앵커 없음)와
    /// `--public-key` 없는 호출은 그대로다.
    #[test]
    fn an_anchored_build_refuses_a_public_key_at_the_route() {
        let kp = keypair();
        let key = anchor(&kp);
        let net = put_rule("key-net", NETWORK);
        sign(&net, &kp);
        let local = put_rule("key-local", LOCAL);
        sign(&local, &kp);
        let unsigned = put_rule("key-unsigned", LOCAL);
        let keyed = |p: &Path| {
            vec![
                "--plugin".to_string(),
                s(p),
                "--public-key".into(),
                "other.pub".into(),
            ]
        };
        for p in [&net, &local, &unsigned] {
            match route(&keyed(p), Some(&key)) {
                Route::Refused(f) => {
                    assert_eq!(f.code(), Code::UsageError, "{}: {}", p.display(), f.message);
                    assert!(f.message.contains("--public-key"), "{}", f.message);
                }
                _ => panic!("앵커 박힌 빌드가 --public-key 를 받았다: {}", p.display()),
            }
        }
        assert!(matches!(route(&keyed(&net), None), Route::Net));
        assert!(matches!(route(&keyed(&local), None), Route::Local));
        let bare = vec!["--plugin".to_string(), s(&local)];
        assert!(matches!(route(&bare, Some(&key)), Route::Local));

        match anchor_only(&keyed(&local), Some(&key)) {
            Err(f) => assert_eq!(f.code(), Code::UsageError, "{}", f.message),
            Ok(()) => panic!("검사 함수가 앵커 박힌 빌드의 --public-key 를 받았다"),
        }
        assert!(anchor_only(&keyed(&local), None).is_ok(), "개발 빌드");
        assert!(anchor_only(&bare, Some(&key)).is_ok(), "--public-key 없음");
    }

    /// 이 기계에서 돌릴 룰의 문(`open_here`)은 지금 OS 가 `platforms` 에 든 룰만 연다 — 다른 OS 하나 · 빈 목록은 사용법
    /// 오류(4)다. 스냅샷을 읽는 길의 문(`open_local`)은 넷 다 연다. 두 빌드(앵커 없음 · 박힌 앵커로 서명 확인)가 같다.
    #[test]
    fn only_a_rule_for_this_os_opens_here() {
        let (this, other) = if cfg!(windows) {
            ("windows", "linux")
        } else {
            ("linux", "windows")
        };
        let kp = keypair();
        let key = anchor(&kp);
        for (name, platforms, opens) in [
            ("this", format!("[{this}]"), true),
            ("both", "[windows, linux]".to_string(), true),
            ("other", format!("[{other}]"), false),
            ("empty", "[]".to_string(), false),
        ] {
            let yaml = LOCAL.replace(
                "platforms: [windows, linux]",
                &format!("platforms: {platforms}"),
            );
            let plugin = put_rule(&format!("here-{name}"), &yaml);
            sign(&plugin, &kp);
            for anchor in [None, Some(key.as_str())] {
                let what = format!("{name} · 앵커 {}", anchor.is_some());
                assert!(
                    open_local(&s(&plugin), anchor).is_ok(),
                    "{what}: 스냅샷을 읽는 길의 문이 열지 못했다"
                );
                match (open_here(&s(&plugin), anchor), opens) {
                    (Ok(_), true) => {}
                    (Err(f), false) => {
                        assert_eq!(f.code(), Code::UsageError, "{what}: {}", f.message);
                        assert!(
                            f.message.contains("platforms") && f.message.contains(&s(&plugin)),
                            "{what}: {}",
                            f.message
                        );
                    }
                    (Ok(_), false) => panic!("{what}: 이 기계의 OS 가 없는 룰을 열었다"),
                    (Err(f), true) => panic!("{what}: {}", f.message),
                }
            }
        }
    }

    /// 쓰지 않은 까닭은 두 언어의 한 문장이고, 그 룰 폴더를 적는다.
    #[test]
    fn every_refusal_reason_is_one_sentence_in_both_languages() {
        let folder = Path::new("plugins").join("demo");
        let shown = folder.display().to_string();
        let hangul = |t: &str| t.chars().any(|c| ('\u{AC00}'..='\u{D7A3}').contains(&c));
        for why in [
            Unusable::NoAnchor,
            Unusable::NotSigned("x".into()),
            Unusable::Tampered("x".into()),
        ] {
            let ko = why.reason(Lang::Ko, &folder);
            let en = why.reason(Lang::En, &folder);
            assert!(ko.ends_with("십시오.") && ko.contains(&shown), "{ko}");
            assert!(
                en.ends_with('.') && en.contains(&shown) && !hangul(&en),
                "{en}"
            );
        }
    }

    /// **룰을 실을 때 형태가 깨진 매니페스트의 힌트가 화면의 언어로 나온다** — `parse_manifest` 는 `schema_hints` 의
    /// 두 말을 `ui().lang` 으로 고른다. 이 시험 실행 파일은 `main` 을 거치지 않아 화면 언어가 기본값(영어)이다 — 힌트
    /// 줄에 영어 문구가 있고 한글이 없다.
    #[test]
    fn schema_hints_on_loading_follow_the_screen_language() {
        assert_eq!(ui().lang, Lang::En, "시험 실행 파일의 화면 언어");
        let hangul = |t: &str| t.chars().any(|c| ('\u{AC00}'..='\u{D7A3}').contains(&c));
        let broken = LOCAL.replace("value: '.evil' }", "value: '.evil', foo: 1 }");
        assert_ne!(broken, LOCAL, "모르는 칸을 넣지 못했다");
        let e = parse_manifest("hinted.yaml", &broken).expect_err("모르는 칸이 통과했다");
        let hints: Vec<&str> = e.message.lines().skip(1).collect();
        assert!(
            hints.iter().any(|h| h.contains("unknown key 'foo'")),
            "영어 힌트가 없다: {e}"
        );
        if let Some(h) = hints.iter().find(|h| hangul(h)) {
            panic!("영어 화면의 힌트에 한글이 있다: {h}");
        }
    }
}
