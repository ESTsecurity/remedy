//! 배포 꾸러미를 만든다 — **받는 사람이 푸는 그 폴더** (설계-09 P10 후속).
//!
//! # 왜 필요한가
//!
//! `docs/operator.md` §0 은 배포물을 *"`remedy.exe` · `plugin.yaml` · 그 옆
//! `rules/*.yar`"* 라고 적어 두었지만, **그것을 만드는 자리가 없었다.** 사람이
//! 손으로 모으면 회차마다 담기는 것이 달라지고, 무엇이 빠졌는지는 받는 사람이
//! 발견한다.
//!
//! # 위협 하나당 꾸러미 하나
//!
//! 전용백신의 본래 모습이다 — 특정 위협이 돌 때 그것만 담은 꾸러미를 내린다.
//! 받는 사람이 고를 일이 없고(안내 모드의 "여럿이면 고르게 한다" 는 예외 경로가
//! 된다), 사건마다 따로 배포한다. 자기에게 없는 위협까지 검사하며 시간을 쓰지
//! 않는다 (결정 2026-09-08).
//!
//! # 서명된 것만 담는다
//!
//! 담기 전에 [`remedy_trust`] 로 확인한다 — 매니페스트가 있고, 서명이 맞고,
//! 파일 목록이 실제와 같아야 한다. **미서명 플러그인을 꾸러미에 넣지 않는다**:
//! 넣으면 받는 사람의 `plugin verify` 가 실패하고, 그때 그것이 배포 사고인지
//! 변조인지 아무도 모른다.
//!
//! 앵커를 확인하는 것은 여기가 아니다 — 그것은 **바이너리를 만들 때** 박히고,
//! 이 명령은 이미 만들어진 바이너리를 담을 뿐이다. 대신 담는 바이너리에 앵커가
//! 박혀 있는지는 `README.txt` 에 적어 사람이 알 수 있게 한다.
//!
//! # 플러그인은 여럿일 수 있다 (A-2 · 2026-10-26)
//!
//! `--plugin` 을 여러 번 준다. 사고 하나에 역할이 둘인 꾸러미 — **점검과 치료** —
//! 를 한 번에 내리기 위한 것이다(사고-대응 설계 §4).
//!
//! **두 번 불러 같은 폴더에 담는 방식은 쓸 수 없다.** 아래 `out.exists()` 검사가
//! 출력 경로에 무엇이든 있으면 거부하기 때문이다. 그 규칙을 느슨하게 하는 쪽이
//! 아니라 한 번에 여럿을 받는 쪽을 골랐다 — 규칙은 *"무엇이 담겼는지 알 수
//! 있게"* 있는 것이고, 두 번 부르기를 허용하면 첫 회차의 파일이 남았는지를
//! 다시 알 수 없게 된다.
//!
//! 받는 사람 쪽은 이미 여럿을 받는다 — 안내 모드가 *"하나면 그것, 여럿이면
//! 고르게 한다"*(2026-09-08 결정 · `discover`). 그래서 코어는 한 줄도 바뀌지
//! 않는다.

use remedy_sdk::catalog::Platform;
use remedy_sdk::manifest::{LocalizedText, NetworkCheck, PluginKind, PluginManifest};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let plugin_dirs = all_of(args, "--plugin")?;
    if plugin_dirs.is_empty() {
        return Err(usage("--plugin"));
    }
    let bin = PathBuf::from(need(args, "--bin")?);
    let out = PathBuf::from(need(args, "--out")?);
    let pubkey = PathBuf::from(need(args, "--public-key")?);

    if !bin.is_file() {
        return Err(format!(
            "{} 가 없다 — 먼저 빌드할 것 (앵커를 박으려면 \
             REMEDY_TRUST_ANCHOR=<base64> cargo build --release)",
            bin.display()
        ));
    }

    // 룰 버전 · 배포 잡이 준 엔진 버전 — 꼴이 틀렸으면 붓기 전에 멈춘다(아래 서명 확인과 같은 까닭).
    let rules = rules_version(root)?;
    shipped_engine()?;

    // ── 1. 서명이 맞는가 ─────────────────────────────────────────
    //
    // **꾸러미를 만드는 자리에서 막는다.** 여기서 통과시키면 그다음 방어선은
    // 고객의 화면이고, 거기서 실패하면 배포 사고와 변조를 구별할 수 없다.
    //
    // **붓기 전에 전부 확인한다.** 하나씩 확인하며 부으면 두 번째가 미서명일 때
    // 첫 번째만 담긴 꾸러미가 남는다 — 반쯤 만들어진 꾸러미가 가장 나쁘다.
    let mut plugins = Vec::new();
    let mut index = Vec::new();
    for dir in &plugin_dirs {
        let (id, version, tree) = verified_identity(dir, &pubkey)?;
        let name = dir
            .file_name()
            .ok_or_else(|| format!("{} 의 폴더 이름이 없다", dir.display()))?
            .to_string_lossy()
            .to_string();
        let yaml = dir.join("plugin.yaml");
        let text =
            std::fs::read_to_string(&yaml).map_err(|e| format!("{}: {e}", yaml.display()))?;
        let m: PluginManifest =
            serde_yaml_ng::from_str(&text).map_err(|e| format!("{}: {e}", yaml.display()))?;
        index.push(IndexRule::of(&name, &id, &version, &m));
        plugins.push(Packed {
            dir: dir.clone(),
            name,
            id,
            version,
            tree,
            treats: m.remediate.is_some(),
            network: m.network,
            data: m.kind == Some(remedy_sdk::manifest::PluginKind::Data),
            full_disk: m.walks_whole_disks(),
        });
    }

    // ── 동반 프로그램 (설계-04 §1 *동반 모듈*) ──────────────────
    //
    // 네트워크 점검 룰은 본체가 돌리지 않고 실행 파일 옆의 `remedy-net` 을 띄워 맡긴다. 그 폴더가
    // 빠진 꾸러미에서는 그 항목이 꺼진 채로 나간다 — 받는 사람이 고를 수 없는 줄을 받는다. 그래서
    // 그런 룰을 담으면서 동반 프로그램을 주지 않으면 여기서 멈춘다.
    let companion = match all_of(args, "--companion")?.as_slice() {
        [] => None,
        [dir] => Some(verified_companion(dir, &pubkey, &bin)?),
        _ => return Err(format!("--companion 은 하나만 준다\n{}", usage_line())),
    };
    if companion.is_none() {
        if let Some(p) = plugins.iter().find(|p| p.network.is_some()) {
            return Err(format!(
                "{} 는 네트워크 점검 룰인데 --companion 이 없다 — 동반 프로그램 없이 내면 받는 \
                 사람의 화면에서 그 항목이 꺼진다.\n  \
                 cargo xtask sign companion --dir <remedy-net 폴더> … 로 서명한 폴더를 줄 것",
                p.dir.display()
            ));
        }
    }

    // **부딪히는 것을 먼저 거부한다.** 폴더 이름이 같으면 `plugins/<이름>/` 에서
    // 덮어써 뒤의 것만 남고, 그래도 README 는 둘을 적는다 — 받는 사람이 없는
    // 플러그인을 찾게 된다.
    //
    // id 가 같으면 **기록이 둘을 가려 세우지 못한다.** `plugin_id` 는 저널
    // (`Event::Start`) · 검증 기록 · 격리물 매니페스트 · 복원 계획이 쓰는 유일한
    // 플러그인 신원이고, `plugin verify` 와 검사·치료 앞의 폐기·하한 판정도
    // `(id, version)` 으로 묻는다 — 같은 id 가 둘이면 어느 룰이 남긴 기록인지, 폐기 항목이 어느 쪽을
    // 겨눈 것인지 되물을 수 없다. (안내 모드의 목록은 id 를 쓰지 않는다 —
    // 매니페스트의 사람 읽는 이름과 번호로 고른다.)
    for (i, a) in plugins.iter().enumerate() {
        for b in &plugins[i + 1..] {
            if same_folder(&a.name, &b.name) {
                return Err(format!(
                    "플러그인 폴더 이름이 같다: {} · {}\n\
                     꾸러미 안에서 plugins\\{} 하나로 겹친다 — 폴더 이름을 달리할 것.\n\
                     **대소문자만 다른 이름도 같은 폴더다** (끝의 '.' · 공백도) — \
                     글자를 바꿔야 한다",
                    a.dir.display(),
                    b.dir.display(),
                    a.name
                ));
            }
            if a.id == b.id {
                return Err(format!(
                    "플러그인 id 가 같다: {} ({} · {})\n\
                     기록·격리물·복원 지점이 어느 룰에서 나온 것인지 구별되지 않고 \
                     폐기 판정도 둘을 한 플러그인으로 본다 — 한 꾸러미에 담지 않는다",
                    a.id,
                    a.dir.display(),
                    b.dir.display()
                ));
            }
        }
    }

    // ── 2. 붓는다 ────────────────────────────────────────────────
    if out.exists() {
        return Err(format!(
            "{} 가 이미 있다 — 지우고 다시 만들 것. 덮어쓰면 앞 회차의 파일이 \
             남아 무엇이 담겼는지 알 수 없게 된다",
            out.display()
        ));
    }
    std::fs::create_dir_all(&out)
        .map_err(|e| format!("{} 를 만들지 못했다: {e}", out.display()))?;

    let exe_name = bin
        .file_name()
        .ok_or_else(|| format!("{} 의 파일 이름이 없다", bin.display()))?;
    copy(&bin, &out.join(exe_name))?;

    // ── 플러그인은 **자기 폴더**에 둔다 ─────────────────────────
    //
    // 실행 파일과 나란히 놓으면 `plugin verify` 가 통과하지 못한다. 그 검사는
    // 디렉터리의 **모든** 파일이 매니페스트에 있기를 요구하고(설계의 핵심인
    // "몰래 추가한 룰" 방어 — `TreeDiff::Extra`), `remedy.exe` 와 `README.txt` 는
    // 플러그인 서명에 들어 있지 않다.
    //
    // 2026-09-08 에 실제로 밟았다. 첫 판이 나란히 놓았고, 받는 사람 흉내를 내
    // `plugin verify --dir .` 를 돌리자 **꾸러미가 자기 검증에 실패했다**
    // (`README.txt`·`remedy.exe`: 서명되지 않은 파일이 들어 있습니다, 종료 5).
    //
    // 폴더를 나누면 검증 경계와 꾸러미 경계가 갈린다. `discover::beside` 가
    // 보는 두 자리 중 `plugins/<이름>/plugin.yaml` 이 바로 이 모양이다.
    //
    // **붓는 목록은 검증이 쓴 그 목록이다.** 전에는 여기서 `collect` 를 다시
    // 불렀는데, 그러면 검증한 트리와 붓는 트리가 갈린다 — 두 호출 사이에 생긴
    // 파일이 서명 없이 꾸러미에 들어가고 아무도 다시 묻지 않는다. 실측으로
    // 결정적인 입력이 있었다(2026-10-26): `--out` 을 `--plugin` 디렉터리 **안**에
    // 두면 방금 만든 출력 폴더 자신이 두 번째 `collect` 에 잡혀 꾸러미에 담기고,
    // 받는 사람의 `plugin verify` 가 *"서명되지 않은 파일이 들어 있습니다"* 로
    // 종료 5 를 낸다. 검증 목록을 쓰면 그 구멍이 닫힌다 — 목록이 만들어진 시점이
    // 출력 폴더가 생기기 **전**이다. 트리를 두 번 읽고 해시하지도 않는다.
    let mut files = Vec::new();
    for p in &plugins {
        let nest = PathBuf::from("plugins").join(&p.name);
        let carry = |rel: &str| -> Result<(), String> {
            copy(&p.dir.join(rel), &out.join(nest.join(rel)))?;
            Ok(())
        };
        for rel in p.tree.keys() {
            carry(rel)?;
            files.push(nest.join(rel).to_string_lossy().to_string());
        }
        // 서명 자체도 담는다 — 받는 사람이 `plugin verify` 로 다시 물을 수 있어야 한다.
        for name in [remedy_trust::MANIFEST_NAME, remedy_trust::SIGNATURE_NAME] {
            carry(name)?;
            files.push(nest.join(name).to_string_lossy().to_string());
        }
    }

    // 룰 버전은 룰 폴더들 옆(`plugins/`)에 둔다 — 룰 폴더를 통째로 바꿔 넣으면 함께 바뀐다. 어느 룰의 서명에도
    // 들지 않는 자리라 `plugin verify` 가 보지 않고, 엔진은 화면에 적기만 한다(`remedy_sdk::rules_version`).
    if let Some(v) = &rules {
        let rel = PathBuf::from("plugins").join(remedy_sdk::rules_version::FILE);
        std::fs::write(out.join(&rel), format!("{v}\n"))
            .map_err(|e| format!("{} 를 쓰지 못했다: {e}", rel.display()))?;
        files.push(rel.to_string_lossy().to_string());
    }

    // 기계가 읽는 룰 목록도 같은 자리에 둔다 — 외부 엔진이 고를 룰을 찾는 곳이다(docs/연동-계약.md). 룰 버전처럼 어느 룰의
    // 서명에도 들지 않고 엔진은 읽지 않는다(룰 폴더의 서명은 엔진이 실행 때 확인한다).
    let rel = PathBuf::from("plugins").join(INDEX_FILE);
    std::fs::write(out.join(&rel), index_json(rules.as_deref(), &index)?)
        .map_err(|e| format!("{} 를 쓰지 못했다: {e}", rel.display()))?;
    files.push(rel.to_string_lossy().to_string());

    // 동반 프로그램도 **검증이 쓴 그 목록**으로 붓는다 — 룰과 같은 까닭이다.
    if let Some(c) = &companion {
        let nest = PathBuf::from(crate::sign::COMPANION);
        let names = c
            .tree
            .keys()
            .map(String::as_str)
            .chain([remedy_trust::MANIFEST_NAME, remedy_trust::SIGNATURE_NAME]);
        for rel in names {
            copy(&c.dir.join(rel), &out.join(nest.join(rel)))?;
            files.push(nest.join(rel).to_string_lossy().to_string());
        }
    }

    let readme = readme(
        root,
        &plugins,
        exe_name.to_string_lossy().as_ref(),
        &files,
        std::env::var("REMEDY_TRUST_ANCHOR").is_ok(),
        companion.is_some(),
    );
    std::fs::write(out.join("README.txt"), readme.as_bytes())
        .map_err(|e| format!("README.txt 를 쓰지 못했다: {e}"))?;

    println!("꾸러미: {}", out.display());
    for p in &plugins {
        println!("  위협  {} {}", p.id, p.version);
    }
    if companion.is_some() {
        println!(
            "  동반 프로그램  {} (네트워크 점검)",
            crate::sign::COMPANION
        );
    }
    println!("  담은 것  {} 개 + README.txt", files.len() + 1);
    println!();
    println!("받는 사람이 `plugin verify --dir <이 폴더>` 로 다시 물을 수 있다.");
    Ok(())
}

/// 꾸러미에 담기로 확인된 플러그인 하나.
struct Packed {
    dir: PathBuf,
    /// 꾸러미 안의 폴더 이름 — `plugins/<name>/`.
    name: String,
    id: String,
    version: String,
    /// **서명과 대조가 끝난** 파일 목록(상대 경로 → 해시). 붓는 것은 이 목록이다 —
    /// 다시 훑으면 그 사이에 생긴 파일이 서명 없이 들어간다.
    tree: BTreeMap<String, String>,
    /// 치료하는 룰인가(`remediate` 가 있다). 찾기만 하는 룰에는 *"계획을 보여 주고 승인을
    /// 기다립니다"* 가 틀린 말이다 — 계획이 없다(2026-11-08 적대적 검토 4바퀴).
    treats: bool,
    /// 네트워크로 점검하는 룰이면 그 종류(`network`) — 이 기계를 보지 않고 동반 프로그램이 맡는다. 쓰는
    /// 법이 다르다(관리자 권한이 필요 없고 주소를 준다). 종류마다 보는 서버 · 받는 주소의 꼴이 다르다(kex 는
    /// 웹서버만이 아니라 SSH 서버도 본다).
    network: Option<NetworkCheck>,
    /// 데이터 룰인가(`kind: data` · 코어 1.12.0) — 검사 항목이 아니라 동반 프로그램이 읽는 기준이다.
    /// README 의 검사 항목 · 실행 명령 · 할 일 안내에 서지 않고, 서명 확인 줄에만 선다.
    data: bool,
    /// 디스크 전체를 걷는 룰인가(`PluginManifest::walks_whole_disks`) — 메뉴의 빠른 검사가 빼서, 그 밖의 룰과
    /// 함께 들면 고르는 화면의 첫 줄이 둘(1 빠른 검사 · 2 정밀 검사)이 된다. README 가 그 화면을 따라 적는다.
    full_disk: bool,
}

/// 꾸러미에 담기로 확인된 동반 프로그램 폴더.
struct Companion {
    dir: PathBuf,
    /// 서명과 대조가 끝난 파일 목록 — 붓는 것은 이 목록이다([`Packed::tree`] 와 같다).
    tree: BTreeMap<String, String>,
}

/// 동반 프로그램 폴더의 서명을 확인한다 — **본체가 띄우기 전에 보는 것과 같은 것**을 담기 전에 본다.
///
/// 서명이 이 키의 것인가 · 파일이 서명한 그대로인가(`verified_identity`) · 서명 주석의 이름이
/// `remedy-net` 이고 버전이 코어 버전인가 · 담는 실행 파일(`--bin`)과 같은 플랫폼의 것인가. 하나라도
/// 어긋난 것을 담으면 받는 사람의 화면에서 *"실행하지 않았습니다"* 로 드러난다 — 그 전에 여기서 막는다.
fn verified_companion(dir: &Path, pubkey: &Path, bin: &Path) -> Result<Companion, String> {
    let (id, version, tree) = verified_identity(dir, pubkey)?;
    let name = crate::sign::COMPANION;
    if id != name {
        return Err(format!(
            "{} 의 서명은 '{id}' 의 것이다 — 동반 프로그램({name})에 한 서명이 아니다.\n  \
             cargo xtask sign companion --dir {} … 로 서명할 것",
            dir.display(),
            dir.display()
        ));
    }
    let core = engine_version()?;
    if version != core {
        return Err(format!(
            "{} 는 버전 {version} 으로 서명됐는데 코어는 {core} 다 — 본체는 같은 버전의 동반 \
             프로그램만 띄운다. 이 판으로 다시 짓고 서명할 것",
            dir.display()
        ));
    }
    let win = bin
        .file_name()
        .is_some_and(|n| n.to_string_lossy().to_ascii_lowercase().ends_with(".exe"));
    let program = if win {
        format!("{name}.exe")
    } else {
        name.to_string()
    };
    if !tree.contains_key(&program) {
        return Err(format!(
            "{} 에 {program} 이 없다 — 담는 실행 파일({})과 같은 플랫폼의 동반 프로그램이어야 한다",
            dir.display(),
            bin.display()
        ));
    }
    Ok(Companion {
        dir: dir.to_path_buf(),
        tree,
    })
}

/// kex 가 사설 대역과 목록 파일(`@경로`)을 받기 시작한 엔진 — README 의 그 안내는 실을 엔진이 이 판 이상일 때만 적는다.
const KEX_RANGES_CORE: (u64, u64, u64) = (1, 34, 0);

/// 배포 잡이 준 '실을 엔진의 버전'(`REMEDY_ENGINE_VERSION` · X.Y.Z) — 없으면 `None`. 룰만 바뀐 출시는 지난 공개본(지금
/// Latest)의 실행 파일을 싣는데, main 의 엔진이 그 공개본보다 앞서 있으면 이 나무의 버전과 다르다(2026-11-21 · 룰 출시
/// 줄을 엔진 상태와 뗐다). 배포 잡은 버전 검사의 `engine` 을 이 이름으로 준다(`ci/version-check.sh`).
fn shipped_engine() -> Result<Option<String>, String> {
    match std::env::var("REMEDY_ENGINE_VERSION") {
        Ok(v) if !v.is_empty() => {
            let ok = v.split('.').count() == 3
                && v.split('.')
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
            if ok {
                Ok(Some(v))
            } else {
                Err(format!("REMEDY_ENGINE_VERSION '{v}' 이 X.Y.Z 꼴이 아니다"))
            }
        }
        _ => Ok(None),
    }
}

/// 꾸러미에 실을 엔진의 버전 — 배포 잡이 줬으면 그 값(`shipped_engine`), 아니면 이 도구를 지은 작업 공간의 버전이다.
/// 동반 프로그램의 서명 버전과 담을 때의 같은 버전 확인이 이 값을 쓴다 — 본체는 자기와 같은 버전으로 서명된 동반 프로그램만
/// 띄우므로, 여기가 어긋나면 받은 사람의 원격 점검이 서지 않는다.
pub(crate) fn engine_version() -> Result<String, String> {
    Ok(shipped_engine()?.unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string()))
}

/// 룰 버전 — 저장소의 `plugins/RULES-VERSION`(`remedy_sdk::rules_version`). 없으면 `None`(저장소 밖의 뿌리 ·
/// 시험), 꼴이 틀리면 거부한다 — 배포 워크플로의 `ci/version-check.sh` 와 같은 꼴이다.
fn rules_version(root: &Path) -> Result<Option<String>, String> {
    let p = root.join("plugins").join(remedy_sdk::rules_version::FILE);
    match std::fs::read_to_string(&p) {
        Ok(t) => remedy_sdk::rules_version::parse(&t)
            .map(|v| Some(v.to_string()))
            .ok_or_else(|| {
                format!(
                    "{} 의 꼴이 틀렸다: {:?} — YYYY.MM.DD(같은 날 둘째부터 .2)",
                    p.display(),
                    t.trim()
                )
            }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

// ─────────────────────────────────────────────────────────────── 기계가 읽는 룰 목록

/// 꾸러미의 기계가 읽는 룰 목록 — `plugins/INDEX.json`(2026-12-13). 외부 엔진이 고를 룰을 찾는 자리다(docs/연동-계약.md).
/// 고르는 열쇠는 룰 id(영구 — 거둔 id 는 docs/거둔-룰.md 의 묘비)이고, 실행은 `--plugin <path>` 다.
pub(crate) const INDEX_FILE: &str = "INDEX.json";
/// 목록의 꼴 번호 — `INDEX.json` 꼴의 판이다(엔진 메이저가 아니다 · 룰만 바뀐 출시는 옛 엔진을 실어 나간다). 칸을 빼거나
/// 형을 바꾸면 올린다 — `cargo xtask contract` 가 바탕 커밋의 이 줄(꼴 그대로 한 줄)과 견준다.
pub(crate) const INDEX_VERSION: u32 = 1;

/// `INDEX.json` 의 글 전체.
#[derive(Serialize)]
struct Index<'a> {
    index_version: u32,
    /// 꾸러미의 룰 버전(`plugins/RULES-VERSION`) — 없으면 null.
    rules_version: Option<&'a str>,
    /// 이 꾸러미에 든 룰 — id 순.
    rules: Vec<&'a IndexRule>,
}

/// `INDEX.json` 의 룰 한 줄 — 칸 값은 매니페스트의 값 그대로다.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct IndexRule {
    id: String,
    version: String,
    /// 꾸러미 뿌리 기준 `plugins/<폴더>/plugin.yaml`(`/` 구분) — `--plugin` 에 그대로 준다.
    path: String,
    name: LocalizedText,
    platforms: Vec<Platform>,
    /// 없으면 null(치료 · 탐지 룰) · `check` · `data`.
    kind: Option<PluginKind>,
    /// 없으면 null · `url` · `kex`.
    network: Option<NetworkCheck>,
    /// 치료 단계(`remediate`)가 있는가.
    remediates: bool,
    min_core: String,
    references: Vec<String>,
}

impl IndexRule {
    /// 서명이 묶은 id · version 과 매니페스트의 나머지 칸으로.
    fn of(folder: &str, id: &str, version: &str, m: &PluginManifest) -> Self {
        IndexRule {
            id: id.to_string(),
            version: version.to_string(),
            path: format!("plugins/{folder}/plugin.yaml"),
            name: m.name.clone(),
            platforms: m.platforms.clone(),
            kind: m.kind,
            network: m.network,
            remediates: m.remediate.is_some(),
            min_core: m.min_core.clone(),
            references: m.references.clone(),
        }
    }
}

/// `INDEX.json` 의 글 — id 순 · 들여 쓴 JSON · 끝 개행 하나(LF · BOM 없음).
fn index_json(rules_version: Option<&str>, rules: &[IndexRule]) -> Result<String, String> {
    let mut sorted: Vec<&IndexRule> = rules.iter().collect();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));
    index_text(&Index {
        index_version: INDEX_VERSION,
        rules_version,
        rules: sorted,
    })
}

/// 목록 하나를 글로 — [`index_json`] 과 견본([`index_samples`])이 같은 길로 직렬화한다.
fn index_text(index: &Index) -> Result<String, String> {
    serde_json::to_string_pretty(index)
        .map(|t| t + "\n")
        .map_err(|e| format!("{INDEX_FILE}: {e}"))
}

/// 칸을 재 보는 견본 둘 — 고를 수 있는 칸을 모두 채운 것과 모두 비운 것(룰은 하나씩). `cargo xtask contract` 가 이 둘을
/// 직렬화한 칸과 값의 종류로 계약 문서의 index 블록(칸 · 형)을 견준다 — 문서의 칸은 두 견본 모두에 있어야 하고(값으로
/// 빼는 `skip_serializing_if` 를 붙이면 비운 견본에서 빠져 걸린다), 형은 두 견본 값 종류의 합이다('문자열 또는 null' 은
/// 두 견본에 문자열과 null 이 함께 나와야 그 형이다 · 칸을 `Option` 으로 넓히면 비운 견본이 null 을 내 문서와 어긋난다).
/// 두 견본 모두 칸마다 손으로 적는다(`..` 로 물려받지 않는다) — 구조체에 칸을 더하면 여기서 컴파일이 멈추고, 비운 견본이
/// 그 칸의 빈 값을 스스로 고르게 된다.
pub(crate) fn index_samples() -> Result<Vec<serde_json::Value>, String> {
    let full = IndexRule {
        id: "a-check".into(),
        version: "1.0.0".into(),
        path: "plugins/a-check/plugin.yaml".into(),
        name: [("en".to_string(), "A".to_string())].into(),
        platforms: vec![Platform::Windows, Platform::Linux],
        kind: Some(PluginKind::Check),
        network: Some(NetworkCheck::Kex),
        remediates: true,
        min_core: "1.0.0".into(),
        references: vec!["https://example.com/a".into()],
    };
    let empty = IndexRule {
        id: String::new(),
        version: String::new(),
        path: String::new(),
        name: LocalizedText::new(),
        platforms: Vec::new(),
        kind: None,
        network: None,
        remediates: false,
        min_core: String::new(),
        references: Vec::new(),
    };
    let indexes = [
        Index {
            index_version: INDEX_VERSION,
            rules_version: Some("2026.12.13"),
            rules: vec![&full],
        },
        Index {
            index_version: INDEX_VERSION,
            rules_version: None,
            rules: vec![&empty],
        },
    ];
    indexes
        .iter()
        .map(|index| {
            let text = index_text(index)?;
            serde_json::from_str(&text).map_err(|e| format!("{INDEX_FILE} 견본: {e}"))
        })
        .collect()
}

/// 서명을 확인하고 (id, version, 확인된 파일 목록) 을 돌려준다.
///
/// **공개키를 인자로 받는다.** 꾸러미를 만드는 사람은 방금 그 키로 서명했으므로
/// 손에 갖고 있고, 여기서 확인하지 않으면 서명이 **우리 키의 것인지**를 아무도
/// 묻지 않은 채 배포된다. 앵커를 박은 바이너리의 `plugin verify` 가 뒤에서 다시
/// 묻지만, 그때는 이미 꾸러미가 만들어진 뒤다.
fn verified_identity(
    dir: &Path,
    pubkey: &Path,
) -> Result<(String, String, BTreeMap<String, String>), String> {
    let manifest_path = dir.join(remedy_trust::MANIFEST_NAME);
    let sig_path = dir.join(remedy_trust::SIGNATURE_NAME);
    for p in [&manifest_path, &sig_path] {
        if !p.is_file() {
            return Err(format!(
                "{} 가 없다 — 서명되지 않은 플러그인은 꾸러미에 담지 않는다.\n  \
                 cargo xtask sign plugin --dir {} --secret-key <키> --signed-at <RFC3339>",
                p.display(),
                dir.display()
            ));
        }
    }
    let key_text = std::fs::read_to_string(pubkey)
        .map_err(|e| format!("{} 를 읽지 못했다: {e}", pubkey.display()))?;
    let anchor =
        remedy_trust::Anchor::from_public_key_file(&key_text).map_err(|e| e.to_string())?;

    let manifest = std::fs::read(&manifest_path)
        .map_err(|e| format!("{} 를 읽지 못했다: {e}", manifest_path.display()))?;
    let signature = std::fs::read_to_string(&sig_path)
        .map_err(|e| format!("{} 를 읽지 못했다: {e}", sig_path.display()))?;

    let verified = remedy_trust::verify_manifest(&anchor, &manifest, &signature)
        .map_err(|e| format!("서명이 이 키의 것이 아니다: {e}"))?;
    let actual = remedy_trust::collect(dir).map_err(|e| e.to_string())?;
    verified
        .check_tree(&actual)
        .map_err(|e| format!("서명한 뒤 파일이 바뀌었다: {e}"))?;

    // 서명 주석의 id·version 이 곧 이 꾸러미의 정체다. plugin.yaml 을 다시 읽어
    // 비교하지 않는다 — 서명이 그 둘을 이미 묶었다.
    let c = verified.comment();
    Ok((c.id.clone(), c.version.clone(), actual))
}

/// 받는 사람이 처음 여는 파일.
///
/// **무엇이 담겼고 무엇을 하면 되는지만 적는다.** 운영 문서를 여기 옮겨 적으면
/// 두 자리가 갈라지고, 갈라지면 어느 쪽이 참인지 알 수 없다.
///
/// # 왜 `anchored_ok` 를 인자로 받는가
///
/// 전에는 이 함수가 `REMEDY_TRUST_ANCHOR` 를 직접 읽었다. 그러면 **두 갈래를
/// 시험으로 잠글 수 없다** — 환경 변수를 바꾸는 시험은 한 프로세스에서 나란히
/// 도는 다른 시험까지 흔들고, 이 크레이트는 `forbid(unsafe_code)` 라 edition
/// 2024 의 `set_var` 를 쓸 수도 없다. 그래서 읽는 자리를 부르는 쪽으로 올렸다.
fn readme(
    root: &Path,
    plugins: &[Packed],
    exe: &str,
    files: &[String],
    anchored_ok: bool,
    companion: bool,
) -> String {
    // 받는 사람의 말로 적는다 — '신뢰 앵커' 는 내부 낱말이다(v1.1.0 적대적 검토). 배포 잡의
    // `ci/release.sh readme` 가 이 문장으로 앵커 판인지 잰다 — 고치면 함께 고친다.
    let anchored = if anchored_ok {
        "이 실행 파일에는 룰 서명을 확인하는 ESTsecurity 공개키가 들어 있습니다."
    } else {
        "주의: 이 바이너리에는 신뢰 앵커가 박혀 있지 않습니다 \
         (개발 빌드). plugin verify 에 --public-key 를 주어야 합니다."
    };

    // ── 어느 플랫폼의 글인가 — **`--bin` 의 이름이 말한다** (결정 10-2) ──
    //
    // 가려야 하는 것은 **이 꾸러미가 풀리는 자리**다. 호스트가 아니다 — 같은
    // 파일의 다른 주석이 *"리눅스에서 만든 꾸러미도 Windows 에서 풀린다"* 고
    // 적고 그래서 플랫폼을 가리지 않는 검사를 넣어 두었는데, **안내문만 한쪽을
    // 전제했다**(2026-10-29 실측 — 우클릭 · SmartScreen · 역슬래시 · CRLF).
    // 리눅스 꾸러미를 내면 **되지 않는 일을 하라고 적는 글**이 함께 나갔다.
    //
    // 신호는 담아 가는 실행 파일의 이름뿐이다. `--target` 은 이 명령에 없고,
    // 호스트의 `cfg!(windows)` 는 교차 빌드에서 반대를 말한다.
    let win = exe.to_ascii_lowercase().ends_with(".exe");
    // **셋을 따로 둔다.** 하나로 묶어 두면 한 자리가 조용히 Windows 꼴로
    // 남는다 — 지금까지가 그 상태였다.
    let sep = if win { "\\" } else { "/" };
    let here = if win { ".\\" } else { "./" };
    // 관리자로 올리는 법이 다르다. Windows 는 **창을** 그렇게 열고, 리눅스는
    // **명령에** 붙인다. `plugin verify` 에도 붙인다 — 준 파일 말고 이 기계의 폐기
    // 목록(기본 상태 폴더)도 읽고, root 가 명령으로 한 번 돌린 뒤의 그 폴더는 root 만
    // 연다(2026-11-07 실측: sudo 없이 `revocations.sig … Permission denied` · 종료 4).
    let sudo = if win { "" } else { "sudo " };
    // 실을 엔진의 버전 — 배포 잡이 주면 그 값이다(룰만 바뀐 출시는 지난 공개본의 실행 파일이라 이 나무의 Cargo.toml 이
    // 아닐 수 있다 · `shipped_engine`). 주지 않으면 전처럼 이 뿌리의 Cargo.toml 이다. 틀린 꼴은 꾸러미를 짓기 전에
    // 동반 프로그램 확인(`engine_version`)이 막는다.
    let core = match shipped_engine() {
        Ok(Some(v)) => v,
        _ => std::fs::read_to_string(root.join("Cargo.toml"))
            .ok()
            .and_then(|t| {
                t.lines()
                    .find(|l| l.trim_start().starts_with("version"))
                    .and_then(|l| l.split('"').nth(1).map(str::to_string))
            })
            .unwrap_or_else(|| "?".into()),
    };

    // 검사 항목 — 데이터 룰(코어 1.12.0)은 동반 프로그램이 읽는 기준일 뿐이라 검사 항목 · 실행 명령 ·
    // 할 일 안내에 서지 않는다. 서명 확인 줄(아래)에는 선다 — 받는 사람이 그 폴더도 확인할 수 있다.
    let checks: Vec<&Packed> = plugins.iter().filter(|p| !p.data).collect();

    let mut s = String::new();
    s.push_str("ESTsecurity 전용백신 — 사용 방법\r\n");
    s.push_str("========================================\r\n\r\n");
    s.push_str(&format!("프로그램  {core}\r\n"));
    // 룰 버전은 프로그램 버전과 따로 오른다 — 룰만 바뀐 출시는 프로그램 버전이 그대로다. 값은 아래 줄들과 같은 칸에.
    if let Ok(Some(v)) = rules_version(root) {
        s.push_str(&format!("룰        {v}\r\n"));
    }
    // **하나일 때의 글자는 그대로 둔다.** `docs/operator.md` 와 화면 캡처가 그 꼴로
    // 돌고 있고, 여럿을 담을 수 있게 되었다는 사실이 하나짜리 꾸러미의 안내문을
    // 바꿀 이유는 없다.
    for p in &checks {
        s.push_str(&format!("검사 항목 {} {}\r\n", p.id, p.version));
    }
    s.push_str(&format!("{anchored}\r\n\r\n"));

    // **쉬운 길을 먼저 적는다.** 앞서 이 절은 관리자 터미널을 열고 폴더로
    // 이동해 긴 명령을 치라고만 했다 — 홈페이지에서 받은 사람에게는 세 단계
    // 모두가 벽이다. 안내 모드가 서면서(2026-09-09) 그럴 필요가 없어졌다:
    // 실행 파일을 우클릭해 관리자로 띄우면 옆의 꾸러미를 스스로 찾는다.
    //
    // **앵커가 없으면 그 길이 막힌다.** 안내 모드는 검증을 통과한 꾸러미만
    // 쓰므로, 앵커 없는 개발 빌드에서는 우클릭해도 "확인할 수 없습니다" 로
    // 끝난다. 그래서 위의 `anchored` 와 같은 갈래로 적는다 — 여기서 갈라
    // 적지 않으면 README 가 되지 않는 일을 하라고 말하게 된다.
    s.push_str("쓰는 법\r\n");
    s.push_str("--------\r\n");
    s.push_str("1. 이 폴더를 통째로 풉니다. 파일을 따로 옮기면 동작하지 않습니다\r\n");
    s.push_str(&format!(
        "   (룰이 plugin.yaml 옆의 rules{sep} 에 있어야 합니다).\r\n"
    ));
    // **기계마다 그 기계의 디스크에.** 메뉴는 치료 기록 · 격리한 파일을 이 폴더에 두고, 재시작 뒤
    // 검사도 이 폴더의 절대 경로로 예약한다 — USB 에서 돌리고 빼면 둘 다 길을 잃는다(2026-11-07 검토).
    s.push_str("   USB · 공유 폴더가 아니라 그 기계의 로컬 디스크에 풀어 실행합니다.\r\n");
    if anchored_ok {
        if win {
            s.push_str(&format!(
                "2. {exe} 를 마우스 오른쪽 단추로 누르고 '관리자 권한으로 실행' 을\r\n"
            ));
            s.push_str("   고릅니다. 이 폴더의 룰을 스스로 찾습니다.\r\n");
        } else {
            // **리눅스에는 우클릭 실행이 없다.** 터미널이 곧 그 자리이고,
            // 관리자는 명령에 붙는다. `stdin` 이 터미널이므로 메뉴는 그대로
            // 열린다(`sudo` 는 tty 를 물려준다).
            s.push_str(&format!(
                "2. 터미널에서 이 폴더로 이동한 뒤 {sudo}{here}{exe} 로 띄웁니다.\r\n"
            ));
            s.push_str("   (시스템을 검사하고 치료하는 도구라 관리자 권한이 필요합니다.)\r\n");
            s.push_str("   이 폴더의 룰을 스스로 찾습니다.\r\n");
        }
        // **묻는다는 것을 미리 알린다.** 안내 모드는 찾은 것이 둘 이상이면 번호를
        // 묻는다(`guided::choose` — 하나면 바로 그것). 그 사실을 적지 않으면 받는
        // 사람은 답을 기다리며 멈춘 화면을 고장으로 본다. 실측으로 드러난
        // 자리다(2026-10-26). 그 질문은 **작업 메뉴보다 먼저** 선다(2026-10-30
        // 진짜 콘솔 실측 — `choose` 가 `menu::run` 앞이다).
        //
        // 그 질문의 1번은 **전부로 검사만**이다(목표 remedy_출시_20261111 기준 3) — 무엇을 노린
        // 위협인지 모르는 사람이 항목을 하나씩 골라 다시 띄우지 않게. 작업이 끝나면 그 질문으로
        // 돌아오므로 *"한 번 더 실행해 고릅니다"* 는 이제 틀린 말이다.
        //
        // 디스크 전체를 걷는 항목이 그 밖의 항목과 함께 들면 그 줄이 **둘**이다(목표 remedy_기본검사_룰관리 ①②) —
        // 1 빠른 검사(그 항목을 뺀다) · 2 정밀 검사(전부). 화면(`guided::scan_lines`)과 같은 갈래로 적는다.
        if checks.len() > 1 {
            let n = checks.len();
            // 화면의 그 줄은 **이 기계를 보는 항목**만 센다(`guided::choose`) — 네트워크 점검은
            // 주소를 적어야 돌아서 한꺼번에 돌리지 않는다. 글이 화면과 같은 수를 말해야 한다.
            let local = checks.iter().filter(|p| p.network.is_none()).count();
            let disk = checks
                .iter()
                .filter(|p| p.network.is_none() && p.full_disk)
                .count();
            let two = disk > 0 && disk < local;
            s.push_str(&format!(
                "   이 폴더에는 검사 항목이 {n}개 들어 있어, 먼저 어느 것을 볼지\r\n"
            ));
            s.push_str("   번호로 묻습니다.\r\n");
            if two {
                s.push_str(&format!(
                    "     1번 '빠른 검사' 는 디스크 전체를 보는 항목 {disk}개를 빼고 검사해\r\n"
                ));
                s.push_str("     결과를 한 번에 보여 줍니다(아무것도 바꾸지 않습니다).\r\n");
                s.push_str(&format!(
                    "     2번 '정밀 검사' 는 그 항목까지 {local}개 모두 검사합니다 — 디스크\r\n"
                ));
                s.push_str("     전체를 보므로 오래 걸릴 수 있습니다.\r\n");
            } else {
                s.push_str(&format!(
                    "     1번 '{local}개 모두 검사만 하기' 는 전부 검사하고 결과를 한 번에\r\n"
                ));
                s.push_str("     보여 줍니다(아무것도 바꾸지 않습니다).\r\n");
            }
            // 치료하는 항목이 무언가를 찾으면 그 화면의 항목 목록 뒤에 *찾은 것 모두 치료하기* 줄이 선다
            // (`guided`) — 그 길을 적는다. 치료하는 항목이 없는 꾸러미에는 그 줄이 서지 않는다.
            if checks.iter().any(|p| p.treats) {
                s.push_str(
                    "     치료할 것을 찾으면 같은 화면의 '찾은 것 모두 치료하기' 로 한 번에\r\n",
                );
                s.push_str("     치료하거나, 항목을 골라 치료합니다.\r\n");
            } else {
                s.push_str("     치료는 항목을 골라서 합니다.\r\n");
            }
            if local != n {
                s.push_str(if two {
                    "     '네트워크 사용' 이 붙은 항목은 주소를 적어야 해서 어느 쪽에도 들지 않습니다.\r\n"
                } else {
                    "     '네트워크 사용' 이 붙은 항목은 주소를 적어야 해서 거기에 들지 않습니다.\r\n"
                });
            }
            s.push_str("   항목을 고르면 무엇을 할지 번호로 묻습니다.\r\n");
        } else {
            s.push_str("   그다음 무엇을 할지 번호로 묻습니다.\r\n");
        }
        // **여기가 메뉴보다 먼저 적혀 있던 자리다.** 2026-10-29 에 작업 메뉴가
        // 서기 전까지 이 절은 *"룰을 스스로 찾아 검사를 시작하고, 무엇을 할지
        // 먼저 보여 준 뒤 승인을 기다립니다"* 라고 적었다 — 그때는 참이었다.
        // 지금은 **검사가 아니라 질문이 먼저** 뜨므로, 고치지 않으면 받는 사람이
        // 가장 먼저 읽는 글이 가장 먼저 보는 화면과 다르다.
        s.push_str("     '검사하고 치료하기' 는 계획을 보여 준 뒤 승인을 기다립니다.\r\n");
        s.push_str("     '검사만 하기' 는 아무것도 바꾸지 않습니다.\r\n");
        s.push_str("     치료한 뒤에는 '치료 전으로 복원하기' 줄을 고를 수 있습니다.\r\n");
        s.push_str("   작업이 끝나면 처음 질문으로 돌아옵니다. 끝내려면 0 을 고릅니다.\r\n");
        // **되돌리기의 전제를 적는다.** 메뉴는 치료 기록 · 격리한 파일을 실행 파일 옆
        // `state` 에 남긴다(menu_state). 다 쓴 도구라고 폴더를 지우면 되돌릴 길이
        // 없어진다 — 새로 푼 폴더의 메뉴는 *"치료한 기록이 없습니다"* 를 띄운다(2026-11-07 실측).
        s.push_str("   치료한 기록과 격리한 파일은 이 폴더의 state 에 남습니다. 되돌릴 일이\r\n");
        s.push_str("   없다고 판단할 때까지 이 폴더를 지우지 마십시오.\r\n");
        s.push_str("\r\n");
        if win {
            s.push_str(
                "   명령 창에서 돌리려면 시작 단추를 오른쪽 단추로 눌러 '터미널(관리자)'\r\n",
            );
            s.push_str("   또는 'Windows PowerShell(관리자)' 를 열고 이 폴더로 이동한 뒤:\r\n\r\n");
        } else {
            s.push_str("   하나만 명령으로 돌리려면:\r\n\r\n");
        }
    } else if win {
        s.push_str("2. 이 바이너리에는 신뢰 앵커가 없어 우클릭 실행만으로는 폴더의 룰을\r\n");
        s.push_str("   확인하지 못합니다. 시작 단추를 마우스 오른쪽 단추로 누르고\r\n");
        s.push_str("   '터미널(관리자)' 또는 'Windows PowerShell(관리자)' 를 고른 뒤\r\n");
        s.push_str("   이 폴더로 이동해:\r\n\r\n");
    } else {
        s.push_str("2. 이 바이너리에는 신뢰 앵커가 없어 띄우기만으로는 폴더의 룰을\r\n");
        s.push_str("   확인하지 못합니다. 터미널에서 이 폴더로 이동해:\r\n\r\n");
    }
    // **여럿이면 줄도 여럿이다.** 한 줄에 둘을 적으면 받는 사람이 그것을 한 번에
    // 돌리는 명령으로 읽는다 — `run` 은 `--plugin` 하나를 받는다. 우클릭으로 띄우면
    // 안내 모드가 *"여럿이면 고르게 한다"* 로 번호를 묻는다(2026-09-08 결정).
    //
    // 네트워크 점검 룰은 여기 적지 않는다 — 쓰는 법이 달라(관리자 권한이 필요 없고 주소를 준다)
    // 아래 *네트워크를 쓰는 점검* 절이 따로 적는다.
    let local: Vec<&Packed> = checks
        .iter()
        .copied()
        .filter(|p| p.network.is_none())
        .collect();
    for p in &local {
        s.push_str(&format!(
            "     {sudo}{here}{exe} run --plugin {here}plugins{sep}{}{sep}plugin.yaml\r\n",
            p.name
        ));
    }
    s.push_str("\r\n");
    if local.is_empty() {
        s.push_str(
            "   (이 폴더에는 이 기계를 검사하는 항목이 없습니다 — 아래 절을 보십시오.)\r\n\r\n",
        );
    } else if local.iter().all(|p| p.treats) {
        s.push_str("   계획을 보여 주고 승인을 기다립니다. --yes 를 붙이면 묻지 않습니다.\r\n\r\n");
    } else {
        s.push_str("   치료하는 항목은 계획을 보여 주고 승인을 기다립니다(--yes 를 붙이면\r\n");
        s.push_str("   묻지 않습니다). 찾기만 하는 항목은 결과만 보여 줍니다.\r\n\r\n");
    }

    // **첫 벽이 플랫폼마다 다르다.** Windows 는 SmartScreen 이고 리눅스는
    // 실행 권한이다 — 둘 다 "받자마자 막힌다" 는 같은 자리이고, 둘 다 이 글이
    // 없으면 사람이 도구를 의심한다. 상대 플랫폼의 벽을 적으면 잡음이다.
    if win {
        s.push_str("받자마자 파란 창이 뜨면\r\n");
        s.push_str("--------------------------\r\n");
        s.push_str("Windows SmartScreen 입니다. 이 도구가 낸 것이 아니라, 인터넷에서 받은\r\n");
        s.push_str("실행 파일 중 평판이 쌓이지 않은 것에 뜹니다. 배포처에서 받은 것이\r\n");
        s.push_str("맞다면 [추가 정보] -> [실행] 을 누릅니다.\r\n\r\n");
    } else {
        // **tar.gz 는 실행 권한을 담는다**(0755). 빠지는 것은 PC 에서 풀어 파일을 서버로
        // 옮긴 경우이고, chmod 로도 안 되면 실행을 막는 마운트(noexec)다(2026-11-07 실측 —
        // tmpfs noexec 에서 chmod 뒤에도 종료 126). 메뉴의 *"root 권한이 없습니다"* 는 다른
        // 벽이라 따로 적는다 — 같은 말로 묶으면 sudo 를 빠뜨린 사람을 chmod 로 보낸다.
        // **sudo 는 실행 권한이 빠진 파일에 'command not found' 라고 한다** — 'Permission denied'
        // 는 noexec 일 때다. 제목에 둘 다 두지 않으면 가장 흔한 경우를 겪은 사람이 이 절을 못 찾는다.
        s.push_str("띄우자마자 'command not found' 나 'Permission denied' 가 나오면\r\n");
        s.push_str("--------------------------------------------------------------\r\n");
        s.push_str("PC 에서 풀어 파일을 서버로 옮기면 실행 권한이 빠질 수 있습니다\r\n");
        s.push_str(
            "(sudo 는 이때 'command not found' 라고 합니다). 한 번만 올려 주면 됩니다.\r\n\r\n",
        );
        s.push_str(&format!("     chmod +x {here}{exe}\r\n\r\n"));
        s.push_str("그래도 같으면 이 폴더가 실행을 막는 자리(noexec — /tmp 등)에 있는\r\n");
        s.push_str("것입니다. 홈 폴더처럼 다른 자리에 다시 푸십시오.\r\n");
        s.push_str("메뉴에 'root 권한이 없습니다' 가 나오면 sudo 를 빠뜨린 것입니다 —\r\n");
        s.push_str(&format!("{sudo}{here}{exe} 로 다시 띄웁니다.\r\n\r\n"));
    }

    // **치료한 뒤 할 일은 위협마다 다르다** — 패널 되살리기 · 자격 증명 바꾸기 · 콘솔에서 할 일.
    // 서버에 남는 안내는 이 파일뿐이라 어디에 있는지와, 모든 위협에 같은 한 가지(공급사 버전을
    // 다시 설치한 뒤에는 되돌리지 않는다 — 격리한 파일이 새 파일을 덮는다)를 적는다(2026-11-07 검토).
    s.push_str("위협이 나오면\r\n");
    s.push_str("--------------\r\n");
    // 괄호 안은 **그 OS 의 위협이 남기는 일**이다 — Windows 판에 리눅스의 일(서비스 · 콘솔)이
    // 적혀 있었다(2026-11-08 적대적 검토 4바퀴).
    if win {
        s.push_str("치료한 뒤 할 일(다시 시작 · 백신 전체 검사 · 비밀번호 바꾸기)은\r\n");
    } else {
        s.push_str("치료한 뒤 할 일(서비스 되살리기 · 비밀번호 바꾸기 · 콘솔에서 할 일)은\r\n");
    }
    s.push_str("위협마다 다릅니다. README 의 '위협별 안내' 를 따르십시오:\r\n");
    s.push_str("  https://github.com/ESTsecurity/remedy#위협별-안내\r\n");
    // 1.35.0 부터 메뉴가 찾은 항목 아래에 그 룰의 꼭 할 일(`must_do`)을 싣는다 — 받은 사람이 먼저 볼 자리다.
    s.push_str("메뉴로 검사하면 꼭 할 일을 적어 둔 항목은 찾은 항목 아래에\r\n");
    s.push_str("그 일을 보여 드립니다.\r\n");
    // **인터넷이 막힌 기계에서도 볼 곳** — 같은 차례가 룰 폴더마다 든 RELEASE.md 에 있다
    // (2026-11-07 적대적 검토: 폐쇄망 서버에는 주소만으로는 볼 곳이 없었다). 2026-12-10 까지는 룰마다
    // 한 줄씩 적어 Windows 27줄 · 리눅스 35줄이었다 — 자리를 알리는 데는 예 하나로 족하다(카드 결정).
    // 예는 서명과 대조한 목록(`tree`)에 RELEASE.md 가 든 첫 룰이다 — 없는 파일을 가리키지 않는다.
    if let Some(first) = checks.iter().find(|p| p.tree.contains_key("RELEASE.md")) {
        s.push_str("인터넷이 막힌 곳이면 같은 차례가 룰 폴더마다 든 RELEASE.md 에\r\n");
        s.push_str(&format!(
            "있습니다(예: {here}plugins{sep}{}{sep}RELEASE.md).\r\n",
            first.name
        ));
    }
    // 공급사 버전을 다시 설치하는 위협은 리눅스 쪽이다(CWPdoor 의 패널). Windows 의 EvilAI 는
    // 정상 프로그램(Node.js)을 건드리지 않아 다시 설치할 것이 없다.
    if !win {
        s.push_str("치료한 프로그램을 공급사 버전으로 다시 설치했다면 치료를 되돌리지\r\n");
        s.push_str("마십시오 — 되돌리면 격리해 둔 파일이 새로 설치한 파일을 덮습니다.\r\n");
    }
    s.push_str("\r\n");

    // **네트워크를 쓰는 항목은 따로 적는다** (코어 1.4.0 · 설계-04 §1 *동반 모듈*). 받는 사람이 알아야
    // 하는 것은 셋이다 — 그 항목이 무엇을 보는가 · 누가 통신하는가 · 끄는 법. 본체가 통신하지 않는다는
    // 것은 이 도구가 폐쇄망에 들어가는 근거라, 폴더에 통신하는 프로그램이 함께 있는 까닭을 여기서 말한다.
    let remote: Vec<&Packed> = plugins.iter().filter(|p| p.network.is_some()).collect();
    if companion && !remote.is_empty() {
        let net = crate::sign::COMPANION;
        // 서버 키 교환(kex)은 웹서버만이 아니라 SSH 서버도 본다 — 그 룰이 든 꾸러미에서만 '서버' 라고 적는다. 웹서버를 보는
        // 룰(url)만 든 꾸러미의 글은 그대로다.
        let kex = remote.iter().any(|p| p.network == Some(NetworkCheck::Kex));
        let server = if kex { "서버" } else { "웹서버" };
        s.push_str("네트워크를 쓰는 점검\r\n");
        s.push_str("----------------------\r\n");
        s.push_str(&format!(
            "'네트워크 사용' 이 붙은 항목은 이 기계가 아니라, 적어 주신 주소의 {server}를\r\n"
        ));
        s.push_str(&format!(
            "바깥에서 봅니다. {exe} 는 통신하지 않습니다 — 그 항목을 고르면 그렇다고\r\n"
        ));
        s.push_str(&format!(
            "알린 뒤 {net} 폴더의 프로그램을 실행해 맡기고, 그 프로그램이 약관 동의를\r\n"
        ));
        s.push_str("받습니다. 관리자 권한이 없어도 됩니다.\r\n");
        s.push_str(&format!(
            "네트워크를 쓰지 않으려면 {net} 폴더를 지우십시오. 그 항목만 꺼지고\r\n"
        ));
        s.push_str("나머지는 그대로 씁니다.\r\n\r\n");
        s.push_str("   명령으로 돌리려면 (--url 은 여러 번 줄 수 있습니다):\r\n\r\n");
        for p in &remote {
            // kex 는 주소를 세 꼴로 받는다 — TLS 는 https://주소 · 주소:포트, SSH 는 ssh://주소[:포트](remedy-net 의 kex
            // 입력 · 스킴 없는 주소:포트는 TLS 라 SSH 를 다른 포트에서 돌리면 ssh:// 에 포트를 붙인다).
            let urls = match p.network {
                Some(NetworkCheck::Kex) => {
                    "--url https://<주소> --url <주소>:<포트> --url ssh://<주소>[:<포트>]"
                }
                Some(NetworkCheck::Url) | None => "--url https://<주소>",
            };
            s.push_str(&format!(
                "     {here}{exe} scan --plugin {here}plugins{sep}{}{sep}plugin.yaml --out-dir {here}out {urls}\r\n",
                p.name
            ));
        }
        // kex 는 코어 1.34.0 부터 사설 대역과 목록 파일(@경로)도 받는다 — 보기 줄은 주소 꼴 그대로 두고 한 문장으로 알린다.
        // '@' 는 PowerShell 에서 다른 뜻이라 두 OS 모두 따옴표로 감싼 꼴을 적는다(셸 둘 다 그 꼴을 그대로 넘긴다).
        // 실을 엔진(`core`)이 그 판일 때만 적는다 — 룰만 바뀐 출시는 지난 공개본을 실어 이 나무의 엔진보다 낮을 수 있고,
        // 그 엔진은 대역 · '@' 를 거절한다. 판을 모르면('?') 적지 않는다.
        let kex_ranges =
            kex && crate::pluginlock::semver3(&core).is_some_and(|v| v >= KEX_RANGES_CORE);
        if kex_ranges {
            s.push_str("\r\n");
            s.push_str(
                "   키 교환 점검의 --url 에는 사설 대역(예: 10.0.0.0/24 · ssh://10.0.0.0/24)과\r\n",
            );
            s.push_str(
                "   목록 파일('@hosts.txt' — 한 줄에 주소나 대역 하나)도 줄 수 있습니다.\r\n",
            );
        }
        s.push_str("\r\n");
    }

    s.push_str("룰의 서명을 확인하려면\r\n");
    s.push_str("------------------------\r\n");
    // **폴더 이름으로 적는다.** 전에는 `id` 로 적었는데 꾸러미의 폴더는 원본
    // 디렉터리 이름으로 만들어진다 — 둘이 다른 플러그인에서는 README 가 없는
    // 경로를 가리켰다(지금 담아 온 `evilai-locust` 는 둘이 같아 드러나지 않았다).
    for p in plugins {
        s.push_str(&format!(
            "     {sudo}{here}{exe} plugin verify --dir {here}plugins{sep}{}\r\n",
            p.name
        ));
    }
    // **통신하는 프로그램도 받는 사람이 같은 명령으로 볼 수 있다** — 룰과 같은 사슬 · 같은 키라
    // 그 명령이 그대로 통한다(드라이런 꾸러미에서 잰 값: 종료 0 · *서명 remedy-net 1.4.0 · 파일 1 개*).
    // 본체가 띄우기 전에 보는 것과 같은 서명이다.
    if companion {
        let net = crate::sign::COMPANION;
        s.push_str(&format!(
            "     {sudo}{here}{exe} plugin verify --dir {here}{net}\r\n"
        ));
        s.push_str("\r\n");
        s.push_str(&format!(
            "마지막 줄은 {net} 폴더(네트워크를 쓰는 프로그램)의 서명입니다.\r\n"
        ));
    }
    s.push_str("\r\n");
    s.push_str("룰이 실행 파일에 든 공개키로 서명한 그대로인지 봅니다. 서명이 맞고\r\n");
    s.push_str("파일이 하나도 바뀌지 않았으면 통과하고, 한 글자라도 다르면 거부하고\r\n");
    s.push_str("어느 파일인지 말합니다. 이 기계의 폐기 목록도 함께 읽으므로 관리자\r\n");
    s.push_str("권한으로 돌립니다. 받은 파일 자체가 배포한 그 파일인지는 릴리스의\r\n");
    s.push_str("SHA256SUMS 로 확인합니다.\r\n\r\n");

    s.push_str("담긴 것\r\n");
    s.push_str("--------\r\n");
    s.push_str(&format!("  {exe}\r\n"));
    for f in files {
        // 담긴 목록은 **풀린 자리의 경로 모양**으로 적는다.
        //
        // **두 꼴이 섞여 들어온다.** 앞 토막은 `PathBuf::join` 이 만들어
        // 호스트의 구분자이고(Windows 에서 `plugins\evilai-locust`), 뒤 토막은
        // 서명 트리의 키라 늘 `/` 다(`rules/evilai.yar`). 한쪽만 바꾸면
        // `plugins\evilai-locust\rules/evilai.yar` 같은 줄이 나간다 — 2026-10-30
        // 에 실제 산출물에서 그 줄을 봤다(시험이 `/` 만 든 입력을 먹여 놓쳤다).
        //
        // 그래서 **먼저 `/` 로 모으고 그다음 목표 구분자로 쓴다.**
        let norm = f.replace('\\', "/").replace('/', sep);
        s.push_str(&format!("  {norm}\r\n"));
    }
    s.push_str("  README.txt\r\n\r\n");

    // 가이드는 이 폴더에 없다 — 경로만 적으면 받은 사람이 열 수 없는 자리를 가리킨다.
    s.push_str("자세한 것은 운영자 가이드에 있습니다:\r\n");
    s.push_str("  https://github.com/ESTsecurity/remedy/blob/main/docs/operator.md\r\n");
    // **줄바꿈도 플랫폼이다.** 본문은 `\r\n` 으로 짜고 리눅스 판에서만 되돌린다 —
    // 반대로 하면 `push_str` 마다 어느 꼴을 썼는지 세어야 하고, 한 자리를
    // 빠뜨리면 섞인 파일이 된다. 지금까지 Windows 판 하나뿐이어서 그 선택이
    // 드러나지 않았다.
    if win {
        s
    } else {
        s.replace("\r\n", "\n")
    }
}

/// 두 폴더 이름이 **같은 폴더로 떨어지는가.**
///
/// 글자 비교로는 모자란다. Windows 는 대소문자를 접어 `Check` 와 `check` 를 같은
/// 디렉터리로 열고, 이름 끝의 `.` 과 공백을 떼어 버린다. A-2 로 꾸러미에
/// `plugins/<이름>/` 이 여럿 생기면서 **그 차이가 조용한 덮어쓰기가 되었다.**
///
/// 실측(2026-10-26)으로 두 결과를 보았다. `A\Check`(id 하나)와 `B\check`(id 둘)를
/// 한 꾸러미에 담으면 종료 0 으로 *"위협 2줄 · 담은 것 12 개"* 를 찍지만 디스크에는
/// `plugins\Check` 하나만 생기고 두 플러그인이 섞인다 — 받는 사람의
/// `plugin verify` 가 종료 5 로 거부한다. **파일 이름 집합이 같으면 더 나쁘다**:
/// 덮어쓰기가 완전해져 한 플러그인이 통째로 사라지는데 `plugin verify` 는
/// **통과 도장을 찍는다.** README 와 stdout 은 둘을 약속한 채다.
///
/// 리눅스에서 만든 꾸러미도 Windows 에서 풀리므로, 플랫폼을 가리지 않고 거부한다.
/// 비용은 폴더 이름을 글자로 달리하는 것뿐이고, 그렇게 짓지 않을 이유가 없다.
fn same_folder(a: &str, b: &str) -> bool {
    let key = |s: &str| s.to_lowercase().trim_end_matches(['.', ' ']).to_string();
    key(a) == key(b)
}

fn copy(from: &Path, to: &Path) -> Result<(), String> {
    if let Some(parent) = to.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("{} 를 만들지 못했다: {e}", parent.display()))?;
    }
    std::fs::copy(from, to)
        .map(|_| ())
        .map_err(|e| format!("{} -> {}: {e}", from.display(), to.display()))
}

fn need(args: &[String], name: &str) -> Result<String, String> {
    let i = args
        .iter()
        .position(|a| a == name)
        .ok_or_else(|| usage(name))?;
    value_after(args, i, name)
}

/// `args[at]` 다음 토막을 값으로 집는다.
///
/// **`--` 로 시작하는 것은 값이 아니다.** 이 검사가 없으면 `--plugin --bin <파일>`
/// 이 `--bin` 을 플러그인 폴더로 읽고, 사람은 *"--bin\MANIFEST 가 없다 — 서명되지
/// 않은 플러그인은 꾸러미에 담지 않는다"* 는 엉뚱한 진단을 받는다. 빼먹은 값을
/// 서명 문제로 말하는 진단은 사람을 틀린 곳으로 보낸다(실측 2026-10-26).
fn value_after(args: &[String], at: usize, name: &str) -> Result<String, String> {
    match args.get(at + 1) {
        Some(v) if !v.starts_with("--") => Ok(v.clone()),
        Some(v) => Err(format!(
            "{name} 뒤에 값이 없다 — {v} 는 다른 옵션이다\n{}",
            usage_line()
        )),
        None => Err(format!("{name} 뒤에 값이 없다\n{}", usage_line())),
    }
}

/// **같은 이름이 여러 번 올 수 있다.** `need` 는 첫 것만 집으므로 `--plugin` 에는
/// 쓸 수 없다 — 둘을 주고 하나만 담긴 꾸러미가 조용히 나오는 것이 가장 나쁘다.
/// 준 순서를 지킨다: README 의 줄 순서가 곧 사람이 읽는 차례다.
///
/// **값 없는 것도 거부한다.** 넘기면 바로 위 문장이 거짓이 된다 —
/// `--plugin a --plugin` 이 조용히 하나짜리 꾸러미를 낸다.
pub(crate) fn all_of(args: &[String], name: &str) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            out.push(PathBuf::from(value_after(args, i, name)?));
            i += 2;
            continue;
        }
        i += 1;
    }
    Ok(out)
}

fn usage(name: &str) -> String {
    format!("{name} 가 없다\n{}", usage_line())
}

fn usage_line() -> String {
    "사용법: cargo xtask package --plugin <플러그인 디렉터리> [--plugin <또 하나> …] \
     --bin <실행 파일> --out <꾸러미 폴더> --public-key <공개키> \
     [--companion <서명된 remedy-net 폴더>]"
        .to_string()
}

// ─────────────────────────────────────────────────────────────── 시험
//
// **README 문구를 잠그는 자리.** 이 파일에는 시험이 없었고 그 문구를 읽는
// 게이트도 없어서, 작업 메뉴가 선 뒤에도 README 가 *"검사를 시작하고"* 라고
// 적은 채 조용히 낡았다(2026-10-30 에 발견). `screens` 린트는 `crates/*/src/`
// 만 걷고 `xtask/` 는 보지 않으므로 그쪽도 이 글을 보지 못한다.
#[cfg(test)]
mod tests {
    use super::*;

    /// 역슬래시와 CR 을 **상수로 둔다.** 시험 본문에 리터럴로 흩뿌리면 어느
    /// 것이 escape 이고 어느 것이 글자인지 읽는 사람이 세어야 한다.
    const BSLASH: &str = "\\";
    const CR: &str = "\r";

    fn packed(name: &str) -> Packed {
        Packed {
            dir: PathBuf::from(name),
            name: name.to_string(),
            id: name.to_string(),
            version: "1.0.0".into(),
            tree: BTreeMap::new(),
            treats: true,
            network: None,
            data: false,
            full_disk: false,
        }
    }

    /// 디스크 전체를 걷는 룰 하나(`%FIXED_DISKS%`) — 찾기만 한다(Log4j 점검과 같은 꼴).
    fn disk(name: &str) -> Packed {
        Packed {
            treats: false,
            full_disk: true,
            ..packed(name)
        }
    }

    /// 데이터 룰 하나 — 검사 항목이 아니라 동반 프로그램이 읽는 기준이다(코어 1.12.0).
    fn data(name: &str) -> Packed {
        Packed {
            treats: false,
            data: true,
            ..packed(name)
        }
    }

    /// 데이터 룰은 검사 항목 · 실행 명령에 서지 않고, 서명 확인 줄에만 선다.
    #[test]
    fn a_data_rule_is_verified_but_not_offered() {
        let ps = vec![packed("rule0"), data("criteria")];
        let r = readme(Path::new("."), &ps, "remedy.exe", &[], true, false);
        assert!(r.contains("검사 항목 rule0 1.0.0"), "{r}");
        assert!(!r.contains("검사 항목 criteria"), "{r}");
        assert!(!r.contains("run --plugin .\\plugins\\criteria"), "{r}");
        let verify = "     .\\remedy.exe plugin verify --dir .\\plugins\\criteria\r\n";
        assert!(r.contains(verify), "{r}");
        // 그 줄을 빼면 하나짜리 꾸러미의 글 그대로다 — 데이터 룰은 '여럿' 으로 세지 않는다.
        let one = readme(
            Path::new("."),
            &[packed("rule0")],
            "remedy.exe",
            &[],
            true,
            false,
        );
        assert_eq!(
            r.replace(verify, ""),
            one,
            "데이터 룰 말고 달라진 줄이 있다"
        );
    }

    /// 네트워크 점검 룰 하나(`network: url`) — 찾기만 하고(치료 없음) 이 기계를 보지 않는다.
    fn remote(name: &str) -> Packed {
        Packed {
            treats: false,
            network: Some(NetworkCheck::Url),
            ..packed(name)
        }
    }

    /// 서버 키 교환 원격 점검 룰 하나(`network: kex`) — 웹서버만이 아니라 SSH 서버도 본다.
    fn kex(name: &str) -> Packed {
        Packed {
            network: Some(NetworkCheck::Kex),
            ..remote(name)
        }
    }

    fn make_for(plugins: usize, anchored: bool, exe: &str) -> String {
        let ps: Vec<Packed> = (0..plugins).map(|i| packed(&format!("rule{i}"))).collect();
        // **운영과 같은 꼴로 먹인다.** `files` 에는 `PathBuf::join` 이 만든
        // 토막(호스트 구분자)과 서명 트리의 키(`/`)가 **섞여** 들어온다.
        // 처음 이 시험은 `/` 만 든 입력을 먹였고, 그래서 통과하면서도 리눅스
        // 판에 역슬래시가 남는 것을 놓쳤다 — 실제 산출물이 그것을 드러냈다
        // (2026-10-30). 시험의 입력이 운영의 입력과 다르면 통과가 거짓이다.
        let files = vec![
            format!("plugins{BSLASH}rule0{BSLASH}plugin.yaml"),
            format!("plugins{BSLASH}rule0{BSLASH}rules/evilai.yar"),
        ];
        readme(Path::new("."), &ps, exe, &files, anchored, false)
    }

    fn make(plugins: usize, anchored: bool) -> String {
        make_for(plugins, anchored, "remedy.exe")
    }

    /// 리눅스 판. **`--bin` 의 이름이 플랫폼을 말한다** — 호스트가 아니다.
    fn make_nix(plugins: usize, anchored: bool) -> String {
        make_for(plugins, anchored, "remedy")
    }

    /// 저장소의 룰 하나를 임시 폴더에 옮겨(매니페스트만) 암호 없는 키로 서명한다.
    fn signed_copy(repo: &Path, id: &str, to: &Path, sk: &minisign::SecretKey) -> PluginManifest {
        std::fs::create_dir_all(to).expect("룰 폴더");
        let text = std::fs::read_to_string(repo.join("plugins").join(id).join("plugin.yaml"))
            .expect("plugin.yaml");
        std::fs::write(to.join("plugin.yaml"), &text).expect("복사");
        let m: PluginManifest = serde_yaml_ng::from_str(&text).expect("매니페스트");
        crate::sign::sign_tree_with(to, &m.id, &m.version, sk, "2026-12-13T00:00:00Z")
            .expect("서명");
        m
    }

    /// INDEX.json 의 룰 한 줄이 매니페스트 그대로인가 — 칸 수도 모두 채운 견본([`index_samples`])의 룰 줄과 같다(비운
    /// 칸이 빠지지 않는다).
    fn assert_index_row(r: &serde_json::Value, m: &PluginManifest) {
        let json = |v: serde_json::Result<serde_json::Value>| v.expect("직렬화");
        assert_eq!(r["id"], m.id.as_str());
        assert_eq!(r["version"], m.version.as_str());
        assert_eq!(r["path"], format!("plugins/{}/plugin.yaml", m.id).as_str());
        assert_eq!(r["name"], json(serde_json::to_value(&m.name)));
        assert_eq!(r["platforms"], json(serde_json::to_value(&m.platforms)));
        assert_eq!(r["kind"], json(serde_json::to_value(m.kind)));
        assert_eq!(r["network"], json(serde_json::to_value(m.network)));
        assert_eq!(r["remediates"], m.remediate.is_some());
        assert_eq!(r["min_core"], m.min_core.as_str());
        assert_eq!(r["references"], json(serde_json::to_value(&m.references)));
        let samples = index_samples().expect("견본");
        let cols = samples[0]["rules"][0].as_object().map(|o| o.len());
        assert_eq!(r.as_object().map(|o| o.len()), cols, "{r}");
    }

    /// 꾸러미에 `plugins/INDEX.json` 이 선다 — 준 룰만 id 순으로(준 차례가 아니다), 칸 값은 매니페스트 그대로, 끝 개행
    /// 하나 · LF · BOM 없음. 룰 폴더 밖(`plugins/` 바로 아래)이라 꾸러미 안 룰의 서명 확인은 그대로 지나고, 담은 것 목록에
    /// 든다. 치료 룰(kind 없음) · 점검 룰 · 데이터 룰 세 갈래를 싣는다.
    #[test]
    fn the_package_carries_an_index_of_its_rules_in_id_order() {
        let repo = crate::workspace_root();
        let tmp = std::env::temp_dir().join(format!("xtask-index-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let root = tmp.join("root");
        std::fs::create_dir_all(root.join("plugins")).expect("폴더");
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace.package]\nversion = \"1.35.1\"\n",
        )
        .expect("Cargo.toml");
        std::fs::write(root.join("plugins/RULES-VERSION"), "2026.12.13\n").expect("룰 버전");
        let kp = minisign::KeyPair::generate_unencrypted_keypair().expect("키쌍");
        let pubkey = tmp.join("test.pub");
        let key_box = kp.pk.to_box().expect("공개키 상자").into_string();
        std::fs::write(&pubkey, key_box).expect("공개키");
        let bin = tmp.join("remedy.exe");
        std::fs::write(&bin, b"MZ").expect("실행 파일");
        let given = ["log4j-check", "evilai-locust", "remedy-net-criteria"];
        let mut args = Vec::new();
        let mut manifests = BTreeMap::new();
        for id in given {
            let dir = tmp.join("src").join(id);
            manifests.insert(id, signed_copy(&repo, id, &dir, &kp.sk));
            args.extend(["--plugin".to_string(), dir.display().to_string()]);
        }
        let out = tmp.join("pkg");
        for (k, v) in [("--bin", &bin), ("--out", &out), ("--public-key", &pubkey)] {
            args.extend([k.to_string(), v.display().to_string()]);
        }
        run(&root, &args).expect("꾸러미");

        let text = std::fs::read_to_string(out.join("plugins").join(INDEX_FILE)).expect("INDEX");
        assert!(
            !text.starts_with('\u{feff}') && !text.contains('\r'),
            "{text:?}"
        );
        assert!(text.ends_with("}\n") && !text.ends_with("\n\n"), "{text:?}");
        let v: serde_json::Value = serde_json::from_str(&text).expect("JSON");
        assert_eq!(v["index_version"], 1);
        assert_eq!(v["rules_version"], "2026.12.13");
        assert_eq!(v.as_object().map(|o| o.len()), Some(3), "{v}");
        let rules = v["rules"].as_array().expect("rules");
        let ids: Vec<&str> = rules.iter().filter_map(|r| r["id"].as_str()).collect();
        assert_eq!(ids, ["evilai-locust", "log4j-check", "remedy-net-criteria"]);
        for r in rules {
            assert_index_row(r, &manifests[r["id"].as_str().expect("id")]);
        }
        let kinds: Vec<serde_json::Value> = rules.iter().map(|r| r["kind"].clone()).collect();
        assert_eq!(
            kinds,
            [serde_json::Value::Null, "check".into(), "data".into()]
        );
        assert_eq!(rules[0]["remediates"], true);

        let readme = std::fs::read_to_string(out.join("README.txt")).expect("README");
        assert!(readme.contains("  plugins\\INDEX.json\r\n"), "{readme}");
        for id in given {
            verified_identity(&out.join("plugins").join(id), &pubkey).expect("꾸러미 안의 서명");
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// 룰 버전이 없는 뿌리(저장소 · 시험)에서는 `rules_version` 이 null 이다 — 칸을 빼지 않는다.
    #[test]
    fn an_index_without_a_rules_version_says_null() {
        let samples = index_samples().expect("견본");
        assert_eq!(samples[0]["rules_version"], "2026.12.13");
        assert_eq!(samples[1]["rules_version"], serde_json::Value::Null);
        assert_eq!(samples[1]["rules"][0]["kind"], serde_json::Value::Null);
        assert_eq!(samples[1]["rules"][0]["network"], serde_json::Value::Null);
    }

    /// 룰 버전 — 뿌리의 `plugins/RULES-VERSION` 을 '프로그램' 줄 바로 아래 같은 칸에 적는다. 파일이 없으면 줄도
    /// 없고(지금까지의 글 그대로), 꼴이 틀리면 꾸러미를 짓지 않는다.
    #[test]
    fn the_readme_carries_the_rules_version_under_the_program_line() {
        let root = std::env::temp_dir().join(format!("xtask-rules-version-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("plugins")).expect("폴더");
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace.package]\nversion = \"1.20.0\"\n",
        )
        .expect("Cargo.toml");
        let file = root.join("plugins").join(remedy_sdk::rules_version::FILE);
        let one = |root: &Path| readme(root, &[packed("rule0")], "remedy.exe", &[], true, false);

        assert_eq!(rules_version(&root), Ok(None));
        let r = one(&root);
        assert!(r.contains("프로그램  1.20.0\r\n검사 항목"), "{r}");

        std::fs::write(&file, "2026.11.15\r\n").expect("룰 버전");
        assert_eq!(rules_version(&root), Ok(Some("2026.11.15".into())));
        let r = one(&root);
        assert!(
            r.contains("프로그램  1.20.0\r\n룰        2026.11.15\r\n검사 항목"),
            "{r}"
        );

        std::fs::write(&file, "2026.11.5\n").expect("틀린 꼴");
        assert!(rules_version(&root).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 받는 사람이 **가장 먼저 읽는 글이 가장 먼저 보는 화면과 같아야 한다.**
    /// 우클릭으로 띄우면 검사가 아니라 질문이 먼저 뜬다.
    #[test]
    fn anchored_readme_asks_before_it_scans() {
        let r = make(1, true);
        assert!(r.contains("무엇을 할지 번호로 묻습니다"), "{r}");
        assert!(!r.contains("검사를 시작하고"), "{r}");
    }

    /// 화면의 줄을 **그 글자 그대로** 적는다 — 받는 사람이 눈으로 맞출 수 있어야
    /// 한다. 이 셋은 `menu.rs` 의 `PLUGIN_ITEMS`·`RUN_ITEMS` 라벨이다.
    #[test]
    fn anchored_readme_quotes_the_menu_lines() {
        let r = make(1, true);
        for line in ["검사하고 치료하기", "검사만 하기", "치료 전으로 복원하기"]
        {
            assert!(r.contains(line), "{line} 이 없다: {r}");
        }
    }

    /// 룰이 여럿이면 **작업 메뉴보다 먼저** 어느 룰인지 묻는다. 그것을 적지
    /// 않으면 받는 사람이 멈춘 화면을 고장으로 본다.
    #[test]
    fn two_rules_warn_that_the_rule_question_comes_first() {
        let r = make(2, true);
        assert!(r.contains("검사 항목이 2개"), "{r}");
        assert!(r.contains("먼저 어느 것을 볼지"), "{r}");
        // 1번은 전부로 검사만이다 — 화면의 그 줄(`guided::choose`)을 글자 그대로 적는다.
        assert!(r.contains("1번 '2개 모두 검사만 하기'"), "{r}");
        // 작업 뒤 그 질문으로 돌아온다 — 다시 실행하라고 하면 틀린 말이다.
        assert!(!r.contains("한 번 더 실행"), "{r}");
        assert!(r.contains("처음 질문으로 돌아옵니다"), "{r}");
        // 하나면 묻지 않으므로 그 줄을 내지 않는다.
        assert!(!make(1, true).contains("먼저 어느 것을 볼지"));
        assert!(!make(1, true).contains("모두 검사만"));
    }

    /// 디스크 전체를 걷는 항목이 그 밖의 항목과 함께 들면 화면의 첫 줄이 둘이다(1 빠른 검사 · 2 정밀 검사 —
    /// `guided::scan_lines`). 글도 그 둘을 적고 *모두 검사만* 한 줄을 말하지 않는다.
    #[test]
    fn a_whole_disk_rule_splits_the_first_line_into_quick_and_full() {
        let ps = vec![packed("php2shell"), disk("log4j"), remote("php2shell-url")];
        let r = readme(Path::new("."), &ps, "remedy", &[], true, true);
        assert!(
            r.contains("1번 '빠른 검사' 는 디스크 전체를 보는 항목 1개를 빼고"),
            "{r}"
        );
        assert!(
            r.contains("2번 '정밀 검사' 는 그 항목까지 2개 모두 검사합니다"),
            "{r}"
        );
        assert!(
            r.contains("주소를 적어야 해서 어느 쪽에도 들지 않습니다"),
            "{r}"
        );
        assert!(!r.contains("모두 검사만 하기"), "{r}");
        // 치료하는 항목(packed)이 들면 화면의 *찾은 것 모두 치료하기* 길을 적는다.
        assert!(r.contains("'찾은 것 모두 치료하기' 로 한 번에"), "{r}");
        // 디스크 전체 항목만 이 기계를 보면 두 검사가 같다 — 화면도 글도 한 줄이다.
        let only = readme(
            Path::new("."),
            &[disk("log4j"), remote("php2shell-url")],
            "remedy",
            &[],
            true,
            true,
        );
        assert!(only.contains("1번 '1개 모두 검사만 하기'"), "{only}");
        assert!(!only.contains("빠른 검사"), "{only}");
        // 치료하는 항목이 없으면 그 줄이 서지 않으므로 적지 않는다.
        assert!(!only.contains("찾은 것 모두 치료하기"), "{only}");
    }

    /// 앵커가 없으면 우클릭 길이 막힌다 — **메뉴를 약속하면 안 된다.**
    /// 그 빌드에서는 안내 모드가 꾸러미를 검증하지 못해 종료 5 로 끝난다.
    #[test]
    fn unanchored_readme_does_not_promise_the_menu() {
        let r = make(1, false);
        assert!(r.contains("확인하지 못합니다"), "{r}");
        assert!(!r.contains("무엇을 할지 번호로 묻습니다"), "{r}");
        assert!(r.contains("신뢰 앵커가 박혀 있지 않습니다"), "{r}");
    }

    /// 🔴 **리눅스 꾸러미에 되지 않는 일을 적지 않는다** (결정 10-2).
    ///
    /// 2026-10-29 까지 이 글은 한 판뿐이었고 우클릭·SmartScreen·역슬래시·CRLF
    /// 를 전제했다. 같은 파일의 다른 검사는 *"리눅스에서 만든 꾸러미도
    /// Windows 에서 풀린다"* 며 플랫폼을 가리지 않는데 **안내문만 한쪽을
    /// 전제했다.**
    #[test]
    fn linux_readme_does_not_tell_windows_things() {
        let r = make_nix(1, true);
        for w in [
            "마우스 오른쪽 단추",
            "SmartScreen",
            "Windows PowerShell",
            "터미널(관리자)",
        ] {
            assert!(!r.contains(w), "리눅스 판에 '{w}' 가 있다: {r}");
        }
        assert!(!r.contains(BSLASH), "역슬래시가 남았다: {r}");
        assert!(!r.contains(CR), "CRLF 가 남았다: {r}");
    }

    /// 리눅스 판은 **터미널과 `sudo`** 로 말한다. 그리고 첫 벽이 다르다 —
    /// Windows 는 SmartScreen 이고 리눅스는 실행 권한이다.
    #[test]
    fn linux_readme_says_terminal_and_sudo() {
        let r = make_nix(1, true);
        assert!(
            r.contains("터미널에서 이 폴더로 이동한 뒤 sudo ./remedy"),
            "{r}"
        );
        assert!(
            r.contains("sudo ./remedy run --plugin ./plugins/rule0/plugin.yaml"),
            "{r}"
        );
        assert!(r.contains("chmod +x ./remedy"), "{r}");
        // chmod 로도 안 되는 벽(noexec)과 sudo 를 빠뜨린 벽을 따로 적는다. 제목에는 sudo 가
        // 실행 권한이 빠진 파일에 내는 말(command not found)도 둔다.
        assert!(r.contains("noexec"), "{r}");
        assert!(
            r.contains("'command not found' 나 'Permission denied'"),
            "{r}"
        );
        assert!(r.contains("'root 권한이 없습니다' 가 나오면"), "{r}");
        // `plugin verify` 도 이 기계의 폐기 목록을 읽는다 — root 가 한 번 돌린 뒤에는
        // sudo 없이 종료 4 다(2026-11-07 실측).
        assert!(
            r.contains("sudo ./remedy plugin verify --dir ./plugins/rule0"),
            "{r}"
        );
    }

    /// 메뉴는 치료 기록을 이 폴더의 `state` 에 남긴다 — 폴더를 지우면 되돌릴 수 없다.
    /// 운영자 가이드는 꾸러미에 없으므로 주소로 적는다.
    #[test]
    fn anchored_readme_says_keep_the_folder_and_where_the_guide_is() {
        for r in [make(1, true), make_nix(2, true)] {
            assert!(r.contains("이 폴더를 지우지 마십시오"), "{r}");
            assert!(r.contains("로컬 디스크에 풀어"), "{r}");
            assert!(r.contains("remedy#위협별-안내"), "{r}");
            assert!(
                r.contains("https://github.com/ESTsecurity/remedy/blob/main/docs/operator.md"),
                "{r}"
            );
            assert!(!r.contains("꾸러미"), "{r}");
        }
        // 치료한 뒤 할 일은 **그 OS 의 위협의 일**이다 — Windows 판에 리눅스의 일(서비스 · 콘솔 ·
        // 공급사 버전 다시 설치)이 적혀 있었다(2026-11-08 적대적 검토 4바퀴).
        let (w, l) = (make(1, true), make_nix(2, true));
        assert!(w.contains("다시 시작 · 백신 전체 검사"), "{w}");
        assert!(
            !w.contains("서비스 되살리기") && !w.contains("치료를 되돌리지"),
            "{w}"
        );
        assert!(
            l.contains("서비스 되살리기") && l.contains("치료를 되돌리지"),
            "{l}"
        );
    }

    /// 찾기만 하는 룰에는 계획이 없다 — *"계획을 보여 주고 승인을 기다립니다"* 는 치료하는
    /// 항목에만 붙인다(2026-11-08 적대적 검토 4바퀴). 치료하는 룰만 든 판은 지금 그대로다.
    #[test]
    fn detect_only_rules_are_not_promised_a_plan() {
        let all_treat = make_nix(2, true);
        assert!(
            all_treat
                .contains("계획을 보여 주고 승인을 기다립니다. --yes 를 붙이면 묻지 않습니다."),
            "{all_treat}"
        );
        let mut ps = vec![packed("rule0"), packed("rule1")];
        ps[1].treats = false;
        let mixed = readme(Path::new("."), &ps, "remedy", &[], true, false);
        assert!(
            mixed.contains("치료하는 항목은 계획을 보여 주고"),
            "{mixed}"
        );
        assert!(
            mixed.contains("찾기만 하는 항목은 결과만 보여 줍니다"),
            "{mixed}"
        );
    }

    /// 네트워크 점검 룰이 든 꾸러미 — 안내문이 **화면과 같은 수**를 말하고, 그 항목이 무엇을 보는지 ·
    /// 누가 통신하는지 · 끄는 법을 따로 적는다. 이 기계를 보는 룰의 명령 줄에는 섞이지 않는다.
    #[test]
    fn a_network_rule_is_explained_apart_from_the_rules_that_scan_this_machine() {
        let ps = vec![
            packed("evilai"),
            packed("php2shell"),
            remote("php2shell-url"),
        ];
        for (exe, here, sep) in [("remedy.exe", ".\\", "\\"), ("remedy", "./", "/")] {
            let r = readme(Path::new("."), &ps, exe, &[], true, true);
            // 화면의 첫 줄은 이 기계를 보는 둘만 센다 — 글도 그 수다.
            assert!(r.contains("검사 항목이 3개 들어 있어"), "{r}");
            assert!(r.contains("1번 '2개 모두 검사만 하기'"), "{r}");
            assert!(
                r.contains("'네트워크 사용' 이 붙은 항목은 주소를 적어야 해서"),
                "{r}"
            );
            // 따로 적은 절 — 본체가 통신하지 않는다는 것 · 끄는 법 · 관리자 권한이 필요 없다는 것.
            assert!(r.contains("네트워크를 쓰는 점검"), "{r}");
            assert!(r.contains(&format!("{exe} 는 통신하지 않습니다")), "{r}");
            assert!(r.contains("remedy-net 폴더를 지우십시오"), "{r}");
            assert!(r.contains("관리자 권한이 없어도 됩니다"), "{r}");
            // 그 룰의 명령은 `scan … --url` 이고 sudo 가 붙지 않는다. `run` 줄에는 없다.
            let scan = format!(
                "     {here}{exe} scan --plugin {here}plugins{sep}php2shell-url{sep}plugin.yaml --out-dir {here}out --url https://<주소>"
            );
            assert!(r.contains(&scan), "{r}");
            assert!(
                !r.contains(&format!("run --plugin {here}plugins{sep}php2shell-url")),
                "{r}"
            );
            // 통신하는 프로그램의 서명도 같은 명령으로 본다 — 룰 줄들 뒤에 한 줄.
            assert!(
                r.contains(&format!("{exe} plugin verify --dir {here}remedy-net\r\n"))
                    || r.contains(&format!("{exe} plugin verify --dir {here}remedy-net\n")),
                "{r}"
            );
        }
        // 그 룰이 없으면 절도 없다 — 이 기계를 보는 룰만 든 꾸러미의 글은 그대로다.
        let plain = readme(
            Path::new("."),
            &[packed("a"), packed("b")],
            "remedy",
            &[],
            true,
            false,
        );
        assert!(!plain.contains("네트워크"), "{plain}");
        assert!(!plain.contains("remedy-net"), "{plain}");
        assert!(plain.contains("1번 '2개 모두 검사만 하기'"), "{plain}");
    }

    /// 웹서버를 보는 룰(url)만 든 꾸러미의 *네트워크를 쓰는 점검* 절은 kex 를 들이기 전과 바이트까지 같다 — 지금
    /// Latest 의 README.txt 다. 두 OS 의 꼴로 절 전체(다음 절 머리까지)를 견준다.
    #[test]
    fn a_url_only_package_keeps_the_network_section_byte_for_byte() {
        let ps = vec![packed("evilai"), remote("php2shell-url-check")];
        for (exe, here, sep, nl) in [
            ("remedy.exe", ".\\", "\\", "\r\n"),
            ("remedy", "./", "/", "\n"),
        ] {
            let r = readme(Path::new("."), &ps, exe, &[], true, true);
            let talks =
                format!("바깥에서 봅니다. {exe} 는 통신하지 않습니다 — 그 항목을 고르면 그렇다고");
            let scan = format!(
                "     {here}{exe} scan --plugin {here}plugins{sep}php2shell-url-check{sep}plugin.yaml --out-dir {here}out --url https://<주소>"
            );
            let want = [
                "네트워크를 쓰는 점검",
                "----------------------",
                "'네트워크 사용' 이 붙은 항목은 이 기계가 아니라, 적어 주신 주소의 웹서버를",
                talks.as_str(),
                "알린 뒤 remedy-net 폴더의 프로그램을 실행해 맡기고, 그 프로그램이 약관 동의를",
                "받습니다. 관리자 권한이 없어도 됩니다.",
                "네트워크를 쓰지 않으려면 remedy-net 폴더를 지우십시오. 그 항목만 꺼지고",
                "나머지는 그대로 씁니다.",
                "",
                "   명령으로 돌리려면 (--url 은 여러 번 줄 수 있습니다):",
                "",
                scan.as_str(),
                "",
                "룰의 서명을 확인하려면",
            ]
            .join(nl);
            assert!(r.contains(&want), "{r}");
            assert!(!r.contains("ssh://") && !r.contains("<포트>"), "{r}");
        }
    }

    /// 실을 엔진의 판만 적힌 뿌리 — readme 는 배포 잡의 값이 없으면 뿌리의 Cargo.toml 에서 그 판을 읽는다.
    fn engine_root(core: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "xtask-engine-{}-{}",
            core.replace('?', "unknown"),
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("폴더");
        std::fs::write(
            root.join("Cargo.toml"),
            format!("[workspace.package]\nversion = \"{core}\"\n"),
        )
        .expect("Cargo.toml");
        root
    }

    /// 서버 키 교환 룰(kex)이 든 꾸러미 — 웹서버만 보는 것이 아니라 '서버' 라고 적고, 그 룰의 명령 보기는 주소 세 꼴
    /// (TLS 둘 · SSH 하나)이고 그 뒤에 대역 · 목록 파일 한 문장(실을 엔진이 1.34.0 이상일 때)이 온다. 함께 든 url 룰의
    /// 명령 줄은 그대로이고, kex 도 이 기계를 보는 항목으로 세지 않는다.
    #[test]
    fn a_kex_rule_says_server_and_shows_the_three_address_forms() {
        let ps = vec![
            packed("evilai"),
            remote("php2shell-url-check"),
            kex("pqc-kex-remote-check"),
        ];
        let root = engine_root("1.34.0");
        for (exe, here, sep, nl) in [
            ("remedy.exe", ".\\", "\\", "\r\n"),
            ("remedy", "./", "/", "\n"),
        ] {
            let r = readme(&root, &ps, exe, &[], true, true);
            assert!(
                r.contains(&format!("적어 주신 주소의 서버를{nl}바깥에서 봅니다.")),
                "{r}"
            );
            assert!(!r.contains("웹서버"), "{r}");
            let kex_scan = format!(
                "     {here}{exe} scan --plugin {here}plugins{sep}pqc-kex-remote-check{sep}plugin.yaml --out-dir {here}out --url https://<주소> --url <주소>:<포트> --url ssh://<주소>[:<포트>]{nl}"
            );
            assert!(r.contains(&kex_scan), "{r}");
            let url_scan = format!(
                "     {here}{exe} scan --plugin {here}plugins{sep}php2shell-url-check{sep}plugin.yaml --out-dir {here}out --url https://<주소>{nl}"
            );
            assert!(r.contains(&url_scan), "{r}");
            // 명령 보기 뒤에 대역 · 목록 파일 한 문장(코어 1.34.0) — 따옴표 친 '@' 꼴, 그다음 절 머리.
            let range = [
                "",
                "   키 교환 점검의 --url 에는 사설 대역(예: 10.0.0.0/24 · ssh://10.0.0.0/24)과",
                "   목록 파일('@hosts.txt' — 한 줄에 주소나 대역 하나)도 줄 수 있습니다.",
                "",
                "룰의 서명을 확인하려면",
            ]
            .join(nl);
            assert!(r.contains(&format!("{kex_scan}{range}")), "{r}");
            // 룰만 바뀐 출시가 1.33.0 을 실으면(또는 판을 모르면) 그 엔진이 거절하는 대역 · 목록 안내를 적지 않는다 —
            // 명령 보기 바로 뒤가 다음 절 머리다.
            for old in ["1.33.0", "?"] {
                let older = engine_root(old);
                let r = readme(&older, &ps, exe, &[], true, true);
                let _ = std::fs::remove_dir_all(&older);
                assert!(
                    !r.contains("사설 대역") && !r.contains("@hosts.txt"),
                    "{old}: {r}"
                );
                let next = ["", "룰의 서명을 확인하려면"].join(nl);
                assert!(r.contains(&format!("{kex_scan}{next}")), "{old}: {r}");
            }
            assert!(r.contains("검사 항목이 3개 들어 있어"), "{r}");
            assert!(r.contains("1번 '1개 모두 검사만 하기'"), "{r}");
            assert!(
                !r.contains(&format!(
                    "run --plugin {here}plugins{sep}pqc-kex-remote-check"
                )),
                "{r}"
            );
        }
        // kex 하나만 든 꾸러미도 '서버' 다.
        let only = readme(
            Path::new("."),
            &[kex("pqc-kex-remote-check")],
            "remedy",
            &[],
            true,
            true,
        );
        assert!(only.contains("적어 주신 주소의 서버를\n"), "{only}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 인터넷이 막힌 기계에서도 위협별 차례를 볼 곳 — 서명과 대조한 목록에 RELEASE.md 가 든
    /// 첫 룰을 예로 한 번만, 그 OS 의 꼴로 적는다(2026-11-07 적대적 검토 · 2026-12-10 목록을 예 하나로).
    /// 메뉴가 찾은 항목 아래에 꼭 할 일을 보여 준다는 줄은 늘 있다(1.35.0).
    #[test]
    fn offline_machines_are_pointed_at_the_records_inside_the_folder() {
        let mut with = packed("ebury-check");
        with.tree.insert("RELEASE.md".into(), "h".into());
        let mut also = packed("cwpdoor-2-clean");
        also.tree.insert("RELEASE.md".into(), "h".into());
        let ps = vec![packed("bare"), with, also];
        let nix = readme(Path::new("."), &ps, "remedy", &[], true, false);
        // 리눅스 판은 줄 끝이 LF 다. 예는 RELEASE.md 가 든 첫 룰 하나 — 룰마다의 목록은 없다.
        assert!(
            nix.contains("있습니다(예: ./plugins/ebury-check/RELEASE.md).\n"),
            "{nix}"
        );
        assert_eq!(nix.matches("RELEASE.md").count(), 2, "{nix}");
        assert!(!nix.contains("plugins/bare/RELEASE.md"), "{nix}");
        assert!(!nix.contains("plugins/cwpdoor-2-clean/RELEASE.md"), "{nix}");
        assert!(
            nix.contains("찾은 항목 아래에\n그 일을 보여 드립니다.\n"),
            "{nix}"
        );
        let win = readme(Path::new("."), &ps, "remedy.exe", &[], true, false);
        assert!(
            win.contains(&format!(
                "있습니다(예: .{BSLASH}plugins{BSLASH}ebury-check{BSLASH}RELEASE.md).{CR}\n"
            )),
            "{win}"
        );
        // 든 것이 없으면 그 줄도 없다 — 없는 파일을 가리키지 않는다. 꼭 할 일 줄은 그래도 있다.
        let none = make(1, true);
        assert!(!none.contains("인터넷이 막힌 곳이면"), "{none}");
        assert!(none.contains("그 일을 보여 드립니다."), "{none}");
    }

    /// Windows 판은 전과 같은 말을 한다 — **분기가 한쪽을 바꾸지 않았다.**
    #[test]
    fn windows_readme_keeps_its_own_words() {
        let r = make(1, true);
        for w in [
            "마우스 오른쪽 단추",
            "SmartScreen",
            ".\\remedy.exe run --plugin .\\plugins\\rule0\\plugin.yaml",
            "rules\\ 에 있어야",
        ] {
            assert!(r.contains(w), "'{w}' 가 없다: {r}");
        }
        assert!(!r.contains("chmod"), "{r}");
        assert!(r.contains(CR), "Windows 판은 CRLF 다: {r}");
    }

    /// 앵커가 없는 리눅스 판도 우클릭을 말하지 않는다.
    #[test]
    fn unanchored_linux_readme_says_terminal_too() {
        let r = make_nix(1, false);
        assert!(r.contains("터미널에서 이 폴더로 이동해"), "{r}");
        assert!(!r.contains("우클릭"), "{r}");
    }
}
