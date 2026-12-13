//! 위협 표 — README 의 *"다루는 위협"* 표(릴리스 본문의 위협 표 · 묶음도 이것으로 짓는다)를 **룰 매니페스트에서 만든다**.
//!
//! # 왜 생성하는가
//!
//! 꾸러미가 OS 별 통합이 되면 받기 전에 무엇이 들었는지 알 자리가 README 와 릴리스 본문뿐이다.
//! 손으로 쓴 표는 룰이 늘 때 반드시 어긋난다 — 그래서 `plugins/*/plugin.yaml` 에서 만든다. 릴리스 본문은 배포 잡이
//! **태그 나무의 매니페스트에서** 지은 표(`--print`)를 `ci/release-notes.sh` 가 본문의 꼴로 바꿔 넣는다.
//!
//! 2026-11-21 부터 룰 PR 은 README 의 표를 고치지 않는다(목표 remedy_하루30건_대응체계 차례 2 — 셋이 함께 지으면 이웃
//! 줄이 부딪히고, 같은 위협을 OS 로 나눠 지으면 git 이 충돌 없이 두 줄로 합쳐 표가 틀렸다). README 의 표는 하루 한 번
//! `cargo xtask views --write` 가 갈아 끼우는 생성물이라 `cargo xtask all` 은 README 와 견주지 않는다(아래 첫 줄).
//!
//! README 는 네 벌이다(2026-12-02 · 목표 remedy_첫인상 E3) — 영어(`README.md` · GitHub 첫 화면) · 한국어 · 중국어 · 일본어.
//! 표는 벌마다 그 말로 짓고, 이름 칸은 한국어 벌만 한국어 이름 · 나머지는 영어 이름이다(룰 스키마에 언어 칸을 더하지 않는다).
//! 릴리스 본문은 영어 본문과 접어 둔 한국어 본문이라(2026-12-06) 한국어 표와 영어 표를 함께 쓴다(`--print [--lang en]`).
//!
//! **README 의 표는 머리 두 줄 빼고 [`LIMIT`] 줄 이하다**(목표 S5 — 룰이 OS 당 300개로 늘어도). 룰마다의 표([`table_in`])가
//! 그 줄 수 이하면 그대로 넣고, 넘으면 제품 · 종류로 묶은 표와 전체 목록 쪽(`docs/threats*.md` · `cargo xtask views` 가 늘
//! 짓는다)으로 가는 링크 한 줄을 넣는다([`readme_table`]). `--print` 는 룰마다의 표 그대로다 — `ci/release-notes.sh` 가 칸
//! 자리로 읽고 같은 종류 여섯 · 차례 · 접기로 묶는다(다른 점은 [`groups`]).
//!
//! ```text
//! cargo xtask threats                    표를 지을 수 있는가 · README 두 표의 몸 줄이 LIMIT 이하인가 · 업데이트
//!                                        내역 두 쪽이 12개월로 갈렸나(차례 · 겹침)(README 와는 견주지 않는다 ·
//!                                        `all` 이 부른다)
//! cargo xtask threats --check            README 네 벌의 표가 지금 룰과 같은가 (아니면 실패)
//! cargo xtask threats --write            README 네 벌의 표를 다시 쓴다
//! cargo xtask threats --print [--lang en] 한국어(기본) · 영어 표를 그대로 낸다(배포 잡의 릴리스 본문)
//! cargo xtask threats --dirs linux       그 OS 의 룰 폴더 (배포 잡이 서명 · 꾸러미에 쓴다)
//! ```

use remedy_sdk::catalog::Platform;
use remedy_sdk::manifest::PluginManifest;
use std::path::{Path, PathBuf};

const BEGIN: &str =
    "<!-- threats:begin — `cargo xtask threats --write` 가 룰에서 만든다. 손으로 고치지 않는다 -->";
const END: &str = "<!-- threats:end -->";

/// README 의 표(위협 표 · 안내 표)와 릴리스 본문의 룰 표가 머리(머리줄 + 구분줄) 빼고 넘지 않는 줄 수(목표 S5).
/// `ci/release-notes.sh` 도 같은 수 · 같은 종류 여섯 · 차례 · 접기로 묶는다(다른 점은 [`groups`]) — 바꾸면 그 스크립트도 같은
/// PR 에서 고친다.
pub(crate) const LIMIT: usize = 25;

/// README 한 벌의 말.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lang {
    En,
    Ko,
    ZhCn,
    Ja,
}

/// README 네 벌 — 영어가 GitHub 첫 화면이다. 배포된 실행 파일이 찍는 `remedy#위협별-안내` 와 고정 글의 `#다루는-위협` 은
/// 영어 벌의 `<a id>` 로 그 절에 닿는다.
pub(crate) const READMES: &[(&str, Lang)] = &[
    ("README.md", Lang::En),
    ("README.ko.md", Lang::Ko),
    ("README.zh-CN.md", Lang::ZhCn),
    ("README.ja.md", Lang::Ja),
];

/// 룰이 하는 일 — 줄을 모으는 열쇠이고, 칸의 글은 벌마다 다르다.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Does {
    Clean,
    Network,
    Check,
}

impl Does {
    /// 칸의 글. 한국어 · 영어는 `ci/release-notes.sh` 의 `job_name` 이 아는 문구다 — 바꾸면 그 스크립트도 같은 PR 에서 고친다.
    fn text(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (Does::Clean, Lang::Ko) => "찾아서 치료합니다 (복원할 수 있습니다)",
            (Does::Network, Lang::Ko) => "적어 주신 주소의 서버를 바깥에서 봅니다 (네트워크 사용)",
            (Does::Check, Lang::Ko) => "찾기만 합니다",
            (Does::Clean, Lang::En) => "Finds and removes it (can be restored)",
            (Does::Network, Lang::En) => {
                "Checks the server at the address you enter, from outside (uses the network)"
            }
            (Does::Check, Lang::En) => "Finds only",
            (Does::Clean, Lang::ZhCn) => "查找并清除（可恢复）",
            (Does::Network, Lang::ZhCn) => "从外部检查您输入的地址上的服务器（使用网络）",
            (Does::Check, Lang::ZhCn) => "仅查找",
            (Does::Clean, Lang::Ja) => "検出して駆除します（復元できます）",
            (Does::Network, Lang::Ja) => {
                "入力したアドレスのサーバーを外部から確認します（ネットワークを使用）"
            }
            (Does::Check, Lang::Ja) => "検出のみ",
        }
    }
}

/// 룰이 하는 일 — 치료가 있으면 치료, 바깥의 서버를 보면 원격, 그 밖은 찾기만.
fn does_of(m: &PluginManifest) -> Does {
    if m.remediate.is_some() {
        Does::Clean
    } else if m.network.is_some() {
        // 이 기계가 아니라 바깥의 서버를 본다 — 받기 전에 알아야 하는 것은 네트워크를 쓴다는 것이다.
        Does::Network
    } else {
        Does::Check
    }
}

/// 묶음 표에서 제품(`product`)을 적지 않은 룰이 서는 종류 줄 — `ci/release-notes.sh` 의 묶음 c1 ~ c6 과 같은 여섯 · 같은
/// 이름(한국어 · 영어는 그 스크립트의 `short_ko` · `short_en`)이고, 이 차례(c1 ~ c6)로 제품 줄보다 먼저 선다.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum KindRow {
    /// c1 — 치료하는 룰(`remediate`).
    Clean,
    /// c2 — 악성코드를 찾기만 하는 룰(아래 어느 것도 아닌 검사).
    Malware,
    /// c3 — 취약한 버전 · 설정 점검(`kind: check`).
    Vuln,
    /// c4 — 적용 · 미적용으로 말하는 점검(`terms: adoption` · 네트워크 아님).
    Adoption,
    /// c5 — 적어 준 웹서버 주소를 바깥에서 보는 점검(`network: url`).
    Url,
    /// c6 — 서버의 키 교환(PQC)을 바깥에서 보는 점검(`network: kex`).
    Kex,
}

impl KindRow {
    /// 판정 차례는 릴리스 본문과 같다 — `network` 가 먼저(kex → c6 · url → c5), 그다음 `terms: adoption` → c4 · `remediate`
    /// → c1 · `kind: check` → c3 · 그 밖 → c2. 서버 키 교환 룰은 `terms: adoption` 도 적으므로(린트) 이 차례라야 c6 이다.
    fn of(m: &PluginManifest) -> KindRow {
        use remedy_sdk::manifest::{NetworkCheck, PluginKind, VerdictTerms};
        if let Some(n) = m.network {
            // `_` 를 쓰지 않는다 — SDK 에 network 값이 늘면 여기서 컴파일이 깨져 묶음을 고르게 한다(본문 스크립트는 모르는
            // network 값에서 멈춘다).
            return match n {
                NetworkCheck::Kex => KindRow::Kex,
                NetworkCheck::Url => KindRow::Url,
            };
        }
        if m.terms == Some(VerdictTerms::Adoption) {
            KindRow::Adoption
        } else if m.remediate.is_some() {
            KindRow::Clean
        } else if m.kind == Some(PluginKind::Check) {
            KindRow::Vuln
        } else {
            KindRow::Malware
        }
    }

    fn name(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (KindRow::Clean, Lang::Ko) => "악성코드 치료",
            (KindRow::Clean, Lang::En) => "Malware treatment",
            (KindRow::Clean, Lang::ZhCn) => "恶意软件清除",
            (KindRow::Clean, Lang::Ja) => "マルウェア駆除",
            (KindRow::Malware, Lang::Ko) => "악성코드 검사",
            (KindRow::Malware, Lang::En) => "Malware detection",
            (KindRow::Malware, Lang::ZhCn) => "恶意软件检测",
            (KindRow::Malware, Lang::Ja) => "マルウェア検出",
            (KindRow::Vuln, Lang::Ko) => "취약한 버전 · 설정 검사",
            (KindRow::Vuln, Lang::En) => "Vulnerable version · setting checks",
            (KindRow::Vuln, Lang::ZhCn) => "易受攻击的版本 · 设置检查",
            (KindRow::Vuln, Lang::Ja) => "脆弱なバージョン · 設定の確認",
            (KindRow::Adoption, Lang::Ko) => "보안 설정 적용 점검",
            (KindRow::Adoption, Lang::En) => "Security setting checks",
            (KindRow::Adoption, Lang::ZhCn) => "安全设置应用检查",
            (KindRow::Adoption, Lang::Ja) => "セキュリティ設定の適用確認",
            (KindRow::Url, Lang::Ko) => "웹서버 주소 대상 네트워크 기반 점검",
            (KindRow::Url, Lang::En) => "Remote checks of a web server address",
            (KindRow::Url, Lang::ZhCn) => "针对网页服务器地址的远程检查",
            (KindRow::Url, Lang::Ja) => "Webサーバーのアドレスに対するリモート確認",
            (KindRow::Kex, Lang::Ko) => "서버 키 교환(PQC) 원격 점검",
            (KindRow::Kex, Lang::En) => "Server key exchange (PQC) remote check",
            (KindRow::Kex, Lang::ZhCn) => "服务器密钥交换（PQC）远程检查",
            (KindRow::Kex, Lang::Ja) => "サーバー鍵交換（PQC）のリモート確認",
        }
    }
}

/// 묶음 표의 줄을 모으는 열쇠 — 제품이 있으면 (제품 소문자, 하는 일), 없으면 종류 줄.
#[derive(Clone, Debug, PartialEq, Eq)]
enum GroupKey {
    Kind(KindRow),
    Product(String, Does),
}

/// 묶음 표의 한 줄 — 그 묶음의 룰 수를 OS 마다(두 OS 를 선언한 룰은 양쪽에 센다).
struct Group {
    key: GroupKey,
    /// 제품 줄의 표시 이름 — 그 열쇠로 처음 나온 룰(폴더 이름순)의 `product` 그대로. 종류 줄은 비어 있다.
    product: String,
    does: Does,
    windows: usize,
    linux: usize,
}

/// 묶음 표의 줄 — 종류 줄이 먼저(`KindRow` 차례 c1 ~ c6), 그다음 제품 줄을 소문자 제품 이름의 바이트 차례로(같으면 처음 나온
/// 차례).
///
/// `ci/release-notes.sh` 의 묶음 꼴(`group_row` · `grouped_out`)과 같은 것: 종류 여섯과 그 판정 차례([`KindRow::of`]) · 열쇠
/// (제품이 있으면 소문자 제품 이름 + 하는 일, 없으면 종류) · 룰마다 셈 · 표시 이름(폴더 이름순 처음 룰의 `product`) · 줄 차례 ·
/// 접기([`fold`]). 다른 것은 하나다 — 그 스크립트의 열쇠는 하는 일 대신 '방식'(종류 줄도 종류 + 방식)이라, 린트를 지난 룰은
/// 종류마다 방식이 하나여서 종류 줄은 같지만 한 제품이 kex · url 원격 점검을 다 가지면 본문에서만 두 줄이다(지금 그런 룰은 없다).
fn groups(plugins: &[(PathBuf, PluginManifest)]) -> Vec<Group> {
    let mut out: Vec<Group> = Vec::new();
    for (_, m) in plugins.iter().filter(|(_, m)| listed(m)) {
        let does = does_of(m);
        let key = match &m.product {
            Some(p) => GroupKey::Product(p.to_lowercase(), does),
            None => GroupKey::Kind(KindRow::of(m)),
        };
        let i = match out.iter().position(|g| g.key == key) {
            Some(i) => i,
            None => {
                out.push(Group {
                    key,
                    product: m.product.clone().unwrap_or_default(),
                    does,
                    windows: 0,
                    linux: 0,
                });
                out.len() - 1
            }
        };
        out[i].windows += usize::from(m.platforms.contains(&Platform::Windows));
        out[i].linux += usize::from(m.platforms.contains(&Platform::Linux));
    }
    // 안정 정렬 — 같은 이름(제품 하나의 하는 일이 둘)은 처음 나온 차례 그대로.
    out.sort_by_key(|g| match &g.key {
        GroupKey::Kind(k) => (false, Some(*k), String::new()),
        GroupKey::Product(p, _) => (true, None, p.clone()),
    });
    out
}

/// 줄이 [`LIMIT`] 를 넘으면 무게가 큰 `LIMIT - 1` 줄(같으면 앞 차례)을 원래 차례대로 남기고, 나머지를 원래 차례대로
/// 돌려준다 — 부르는 쪽이 나머지를 '그 밖 N개' 한 줄로 끝에 붙인다. 넘지 않으면 나머지는 비어 있다.
pub(crate) fn fold<T>(rows: Vec<T>, weight: impl Fn(&T) -> usize) -> (Vec<T>, Vec<T>) {
    if rows.len() <= LIMIT {
        return (rows, Vec::new());
    }
    let mut by_weight: Vec<usize> = (0..rows.len()).collect();
    by_weight.sort_by_key(|&i| (std::cmp::Reverse(weight(&rows[i])), i));
    let keep: std::collections::BTreeSet<usize> = by_weight[..LIMIT - 1].iter().copied().collect();
    let (mut kept, mut rest) = (Vec::new(), Vec::new());
    for (i, r) in rows.into_iter().enumerate() {
        if keep.contains(&i) {
            kept.push(r);
        } else {
            rest.push(r);
        }
    }
    (kept, rest)
}

/// 접은 나머지 묶음 `n` 개의 이름.
pub(crate) fn more_label(n: usize, lang: Lang) -> String {
    match lang {
        Lang::Ko => format!("그 밖 {n}개"),
        Lang::En => format!("{n} more"),
        Lang::ZhCn => format!("其他 {n} 个"),
        Lang::Ja => format!("その他 {n} 件"),
    }
}

/// 전체 목록 쪽 — 룰마다의 위협 표와 표지마다의 안내 표를 다 싣는다. `cargo xtask views` 가 README 의 표를 묶지 않을 때도 늘
/// 짓는다 — 묶음 꼴의 릴리스 본문이 main 의 이 쪽을 절대 주소로 가리켜, 쪽이 없으면(지우거나 · 처음 넘는 출시 때 아직 없으면)
/// 공개된 본문의 링크가 404 가 된다.
pub(crate) fn full_list(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "docs/threats.md",
        Lang::Ko => "docs/threats.ko.md",
        Lang::ZhCn => "docs/threats.zh-CN.md",
        Lang::Ja => "docs/threats.ja.md",
    }
}

/// 표의 몸 줄 수 — `|` 로 시작하는 줄에서 머리 두 줄(머리줄 · 구분줄)을 뺀 것.
pub(crate) fn body_lines(table: &str) -> usize {
    table
        .lines()
        .filter(|l| l.starts_with('|'))
        .count()
        .saturating_sub(2)
}

/// 룰마다의 위협 표([`table_in`])의 몸 줄 수.
pub(crate) fn table_rows(plugins: &[(PathBuf, PluginManifest)]) -> usize {
    rows(plugins).len()
}

/// 제품 · 종류로 묶은 위협 표 — 칸은 그 묶음의 룰 수(OS 마다 · 0 이면 '—'). 묶음 줄이 [`LIMIT`] 를 넘으면 접는다.
fn grouped_table(plugins: &[(PathBuf, PluginManifest)], lang: Lang) -> String {
    let count = |n: usize| {
        if n == 0 {
            "—".to_string()
        } else {
            n.to_string()
        }
    };
    let (kept, rest) = fold(groups(plugins), |g| g.windows + g.linux);
    let head = match lang {
        Lang::Ko => "| 제품 · 종류 | 하는 일 | Windows | Linux |",
        Lang::En => "| Product · kind | What it does | Windows | Linux |",
        Lang::ZhCn => "| 产品 · 类别 | 作用 | Windows | Linux |",
        Lang::Ja => "| 製品 · 種類 | 動作 | Windows | Linux |",
    };
    let mut out = format!("{head}\n|---|---|---|---|\n");
    for g in &kept {
        let name = match g.key {
            GroupKey::Kind(k) => k.name(lang),
            GroupKey::Product(..) => g.product.as_str(),
        };
        out.push_str(&format!(
            "| {name} | {} | {} | {} |\n",
            g.does.text(lang),
            count(g.windows),
            count(g.linux)
        ));
    }
    if !rest.is_empty() {
        out.push_str(&format!(
            "| {} | — | {} | {} |\n",
            more_label(rest.len(), lang),
            count(rest.iter().map(|g| g.windows).sum()),
            count(rest.iter().map(|g| g.linux).sum())
        ));
    }
    out
}

/// README 한 벌의 위협 표 — 룰마다의 표가 [`LIMIT`] 줄 이하면 그 표 그대로([`table_in`] 과 바이트까지 같다), 넘으면 묶음 표와
/// 전체 목록 쪽으로 가는 링크 한 줄(표가 끝나게 빈 줄 하나를 사이에 둔다).
pub(crate) fn readme_table(plugins: &[(PathBuf, PluginManifest)], lang: Lang) -> String {
    if table_rows(plugins) <= LIMIT {
        return table_in(plugins, lang);
    }
    let link = match lang {
        Lang::Ko => "룰마다 이름 · 버전 · 참고: [전체 목록]",
        Lang::En => "Each rule's name, version and reference: [full list]",
        Lang::ZhCn => "每条规则的名称 · 版本 · 参考：[完整列表]",
        Lang::Ja => "ルールごとの名前 · バージョン · 参考：[全一覧]",
    };
    format!(
        "{}\n{link}({})\n",
        grouped_table(plugins, lang),
        full_list(lang)
    )
}

/// 표의 머리 — 셋째 · 넷째 칸은 OS 다(`ci/release-notes.sh` 가 한국어 표의 칸을 자리로 읽는다).
fn head(lang: Lang) -> [&'static str; 3] {
    match lang {
        Lang::Ko => ["룰", "하는 일", "참고"],
        Lang::En => ["Rule", "What it does", "Reference"],
        Lang::ZhCn => ["规则", "作用", "参考"],
        Lang::Ja => ["ルール", "動作", "参考"],
    }
}

/// 그 커밋 · 태그(`rev`)의 제품 룰 — git 에서 `plugins/<이름>/plugin.yaml` 을 읽어 이름순으로. 지난 출시의 업데이트
/// 내역 칸을 다시 지을 때 그 출시의 이름 · 차례로 짓는다(`crate::fragments`).
pub(crate) fn plugins_at(root: &Path, rev: &str) -> Result<Vec<(PathBuf, PluginManifest)>, String> {
    let mut out = Vec::new();
    for path in crate::gitbase::ls(root, rev, "plugins")? {
        let parts: Vec<&str> = path.split('/').collect();
        if parts.len() != 3 || parts[2] != "plugin.yaml" {
            continue;
        }
        let Some(bytes) = crate::gitbase::show(root, rev, &path)? else {
            continue;
        };
        let m: PluginManifest = serde_yaml_ng::from_str(&String::from_utf8_lossy(&bytes))
            .map_err(|e| format!("{rev}:{path}: {e}"))?;
        out.push((PathBuf::from("plugins").join(parts[1]), m));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// 제품 룰 — `plugins/<이름>/plugin.yaml` 을 이름순으로.
pub(crate) fn plugins(root: &Path) -> Result<Vec<(PathBuf, PluginManifest)>, String> {
    let dir = root.join("plugins");
    let mut out = Vec::new();
    for e in std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let p = e.map_err(|e| e.to_string())?.path();
        let yaml = p.join("plugin.yaml");
        if !yaml.exists() {
            continue;
        }
        let text =
            std::fs::read_to_string(&yaml).map_err(|e| format!("{}: {e}", yaml.display()))?;
        let m: PluginManifest =
            serde_yaml_ng::from_str(&text).map_err(|e| format!("{}: {e}", yaml.display()))?;
        out.push((p, m));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn os_label(p: Platform) -> &'static str {
    match p {
        Platform::Windows => "Windows",
        Platform::Linux => "Linux",
        Platform::Darwin => "macOS",
    }
}

/// 링크 글자는 주소의 호스트만 — 표가 넘치지 않게.
fn host_of(url: &str) -> &str {
    let rest = url.split("://").nth(1).unwrap_or(url);
    rest.split('/').next().unwrap_or(rest)
}

/// 표의 한 줄 — **같은 점검은 OS 가 달라도 한 줄이다** (2026-11-11 결정 · 목표 remedy_PHP스캐너통합 결정 26).
///
/// 같은 점검의 Windows 룰과 리눅스 룰이 줄을 따로 쓰면 같은 이름이 두 번 읽히고, 어느 OS 에 있는지는 줄을
/// 견줘야 안다. 이름 · 하는 일 · 참고가 같으면 한 줄로 모으고, OS 마다 칸을 두어 그 OS 의 폴더 · 버전을 적는다.
struct Row {
    /// 한국어 이름 — 줄을 모으는 열쇠이고 업데이트 내역의 위협 소제목이다.
    name: String,
    /// 영어 이름 — 영어 · 중국어 · 일본어 벌의 이름 칸(그 줄에 처음 선 룰의 것).
    name_en: String,
    does: Does,
    refs: String,
    windows: Vec<String>,
    linux: Vec<String>,
    /// 이 줄에 선 룰의 id(처음 나온 차례) — 업데이트 내역 조각을 위협 소제목으로 묶을 때 쓴다.
    ids: Vec<String>,
}

/// 표에 서는 룰인가 — 데이터 룰(`kind: data` · 코어 1.12.0)은 위협을 다루지 않고 동반 프로그램이 읽는
/// 기준을 담을 뿐이라 표에 서지 않는다. 꾸러미에는 들어간다(`--dirs`).
pub(crate) fn listed(m: &PluginManifest) -> bool {
    m.kind != Some(remedy_sdk::manifest::PluginKind::Data)
}

/// 표의 줄 하나 — 한국어 이름 · 영어 이름 · 그 줄의 룰 id.
pub(crate) struct Named {
    pub name: String,
    pub name_en: String,
    pub ids: Vec<String>,
}

/// 표의 줄을 표의 차례로 — 업데이트 내역 · 릴리스 본문 2절의 `### <위협>` 차례와 이름이 이것이다(`crate::fragments` ·
/// 한국어 칸은 한국어 이름 · 영어 칸은 영어 이름).
pub(crate) fn order(plugins: &[(PathBuf, PluginManifest)]) -> Vec<Named> {
    rows(plugins)
        .into_iter()
        .map(|r| Named {
            name: r.name,
            name_en: r.name_en,
            ids: r.ids,
        })
        .collect()
}

/// 표의 줄 — Windows 에 있는 줄이 먼저, 그 안은 폴더 이름순(처음 나온 차례).
fn rows(plugins: &[(PathBuf, PluginManifest)]) -> Vec<Row> {
    let mut rows: Vec<Row> = Vec::new();
    for (dir, m) in plugins.iter().filter(|(_, m)| listed(m)) {
        let name = m
            .name
            .get("ko")
            .or_else(|| m.name.get("en"))
            .cloned()
            .unwrap_or_else(|| m.id.clone());
        let name_en = m
            .name
            .get("en")
            .or_else(|| m.name.get("ko"))
            .cloned()
            .unwrap_or_else(|| m.id.clone());
        let does = does_of(m);
        let refs = m
            .references
            .first()
            .map(|u| format!("[{}]({u})", host_of(u)))
            .unwrap_or_else(|| "—".into());
        let folder = dir.file_name().unwrap_or_default().to_string_lossy();
        let cell = format!("`{folder}` {}", m.version);
        let i = match rows
            .iter()
            .position(|r| r.name == name && r.does == does && r.refs == refs)
        {
            Some(i) => i,
            None => {
                rows.push(Row {
                    name,
                    name_en,
                    does,
                    refs,
                    windows: Vec::new(),
                    linux: Vec::new(),
                    ids: Vec::new(),
                });
                rows.len() - 1
            }
        };
        rows[i].ids.push(m.id.clone());
        if m.platforms.contains(&Platform::Windows) {
            rows[i].windows.push(cell.clone());
        }
        if m.platforms.contains(&Platform::Linux) {
            rows[i].linux.push(cell);
        }
    }
    // 안정 정렬 — Windows 에 있는 줄이 먼저, 같은 쪽 안에서는 처음 나온 차례(폴더 이름순) 그대로.
    rows.sort_by_key(|r| r.windows.is_empty());
    rows
}

/// 룰마다의 위협 표 — 그 벌의 말로. 이 표가 서는 자리는 셋이다: README(몸 줄이 [`LIMIT`] 이하일 때 그대로 · [`readme_table`]) ·
/// `--print`(릴리스 본문) · 전체 목록 쪽(`docs/threats*.md` · `cargo xtask views` 가 늘 짓는다).
///
/// 릴리스 본문은 `ci/release-notes.sh` 가 한국어 · 영어 표(`--print [--lang en]`)를 읽어 '하는 일' 칸을 '방식' 칸(머리 ·
/// 값)으로 바꿔 넣는다 — 칸은 자리로 읽고(셋째 · 넷째가 Windows · Linux 가 아니면 멈춘다), 값은 그 스크립트의 `job_name`
/// 이 아는 `does` 문구여야 한다. 칸의 차례나 `does` 문구를 바꾸면 그 스크립트도 같은 PR 에서 고친다 — PR 의 CI 가
/// `ci/release-notes-test.sh` 로 지금 표 둘을 그 스크립트에 넣어 본다(배포 잡은 태그에서만 돈다).
pub(crate) fn table_in(plugins: &[(PathBuf, PluginManifest)], lang: Lang) -> String {
    let rows = rows(plugins);
    let cell = |v: &[String]| {
        if v.is_empty() {
            "—".to_string()
        } else {
            v.join(" · ")
        }
    };
    let [rule, does, refs] = head(lang);
    let mut out = format!(
        "| {rule} | {does} | {} | {} | {refs} |\n|---|---|---|---|---|\n",
        os_label(Platform::Windows),
        os_label(Platform::Linux)
    );
    for r in rows {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            if lang == Lang::Ko {
                &r.name
            } else {
                &r.name_en
            },
            r.does.text(lang),
            cell(&r.windows),
            cell(&r.linux),
            r.refs
        ));
    }
    out
}

/// README 의 표 구간(표지 둘 사이)을 돌려준다.
fn section(readme: &str, file: &str) -> Result<(usize, usize), String> {
    let b = readme
        .find(BEGIN)
        .ok_or_else(|| format!("{file} 에 표지가 없다: {BEGIN}"))?;
    let e = readme[b..]
        .find(END)
        .map(|i| b + i)
        .ok_or_else(|| format!("{file} 에 끝 표지가 없다: {END}"))?;
    Ok((b + BEGIN.len(), e))
}

pub fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let plugins = plugins(root)?;
    if let Some(i) = args.iter().position(|a| a == "--dirs") {
        let os = args.get(i + 1).ok_or("--dirs <windows|linux>")?;
        let want = match os.as_str() {
            "windows" => Platform::Windows,
            "linux" => Platform::Linux,
            other => return Err(format!("모르는 OS: {other} (windows · linux)")),
        };
        for (dir, m) in &plugins {
            if m.platforms.contains(&want) {
                let rel = dir.strip_prefix(root).unwrap_or(dir);
                println!("{}", rel.to_string_lossy().replace('\\', "/"));
            }
        }
        return Ok(());
    }

    if args.iter().any(|a| a == "--print") {
        let lang = match args.iter().position(|a| a == "--lang") {
            None => Lang::Ko,
            Some(i) => match args.get(i + 1).map(String::as_str) {
                Some("ko") => Lang::Ko,
                Some("en") => Lang::En,
                other => return Err(format!("--lang {other:?} — ko · en 가운데 하나다")),
            },
        };
        print!("{}", table_in(&plugins, lang));
        return Ok(());
    }

    let n = plugins.iter().filter(|(_, m)| listed(m)).count();
    let mut stale = Vec::new();
    for &(file, lang) in READMES {
        let path = root.join(file);
        let readme =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let next = replace(&readme, file, &readme_table(&plugins, lang))?;
        if next != readme {
            if args.iter().any(|a| a == "--write") {
                std::fs::write(&path, next).map_err(|e| format!("{}: {e}", path.display()))?;
                println!("threats 갱신 — {file} 의 위협 표를 룰 {n}개로 다시 썼다");
            }
            stale.push(file);
        }
    }
    if args.iter().any(|a| a == "--write") {
        if stale.is_empty() {
            println!(
                "threats OK — README {}벌의 위협 표가 룰 {n}개와 같다",
                READMES.len()
            );
        }
        return Ok(());
    }
    if args.iter().any(|a| a == "--check") {
        if stale.is_empty() {
            println!(
                "threats OK — README {}벌의 위협 표가 룰 {n}개와 같다",
                READMES.len()
            );
            return Ok(());
        }
        return Err(format!(
            "위협 표가 룰과 다르다: {} — `cargo xtask views --write`(또는 `bash ci/batch.sh views`) — 전체 목록 쪽과 함께",
            stale.join(" · ")
        ));
    }
    // 기본(`all`) — 표를 지을 수 있는가. README 의 표는 하루 한 번 갈아 끼우는 생성물이라 견주지 않는다. 대신 지금 자료로
    // 지은 README 두 표의 몸 줄이 LIMIT 이하인가와 업데이트 내역 본 쪽이 12개월인가를 본다(목표 S5).
    let (threat_lines, guide_lines) = limits(root, &plugins)?;
    crate::views::history_check(root)?;
    println!(
        "threats OK — 룰 {n}개로 표를 지었다(README 위협 표 {threat_lines}줄 · 안내 표 {guide_lines}줄 — {LIMIT}줄 이하 · \
         업데이트 내역 본 쪽 12개월){}",
        if stale.is_empty() {
            String::new()
        } else {
            format!(
                " ({} 의 표는 낡았다 — 하루 한 번 `cargo xtask views --write` 가 갈아 끼운다)",
                stale.join(" · ")
            )
        }
    );
    Ok(())
}

/// 지금 자료로 지은 README 네 벌의 위협 표 · 안내 표의 몸 줄이 [`LIMIT`] 이하인가 — 가장 긴 위협 표 · 안내 표의 몸 줄 수.
fn limits(root: &Path, plugins: &[(PathBuf, PluginManifest)]) -> Result<(usize, usize), String> {
    let path = root.join(crate::views::GUIDE);
    let guide = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let (mut threat_max, mut guide_max) = (0, 0);
    for &(file, lang) in READMES {
        for (what, table, max) in [
            ("위협 표", readme_table(plugins, lang), &mut threat_max),
            (
                "안내 표",
                crate::views::guide_table(&guide, lang)?,
                &mut guide_max,
            ),
        ] {
            let n = body_lines(&table);
            if n > LIMIT {
                return Err(format!(
                    "{file} 의 {what} 가 머리 빼고 {n}줄이다 — {LIMIT}줄 이하여야 한다(묶음 · 접기가 어긋났다)"
                ));
            }
            *max = (*max).max(n);
        }
    }
    Ok((threat_max, guide_max))
}

/// README 한 벌의 표 구간을 `table` 로 갈아 끼운 글.
pub(crate) fn replace(readme: &str, file: &str, table: &str) -> Result<String, String> {
    let (s, e) = section(readme, file)?;
    Ok(format!("{}\n{table}{}", &readme[..s], &readme[e..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 한국어 표 — `--print` 가 내는 것.
    fn table(plugins: &[(PathBuf, PluginManifest)]) -> String {
        table_in(plugins, Lang::Ko)
    }

    #[test]
    fn link_text_is_the_host() {
        assert_eq!(host_of("https://blog.example.com/a/b"), "blog.example.com");
        assert_eq!(host_of("example.com/x"), "example.com");
    }

    /// 시험용 룰 하나 — 폴더 · 이름 · OS 만 다르게.
    fn rule(folder: &str, name: &str, platforms: &str) -> (PathBuf, PluginManifest) {
        rule_with(folder, name, platforms, &Shape::default())
    }

    /// 시험용 룰의 갈래 — 제품 · 종류(`kind`) · 치료 · 네트워크 · 판정 낱말(`terms`).
    #[derive(Clone, Copy, Default)]
    struct Shape {
        product: Option<&'static str>,
        kind: Option<&'static str>,
        clean: bool,
        network: Option<&'static str>,
        terms: Option<&'static str>,
    }

    /// 시험용 룰 하나 — [`rule`] 에 제품 · 종류 · 치료 · 네트워크 · 판정 낱말을 더해.
    fn rule_with(
        folder: &str,
        name: &str,
        platforms: &str,
        s: &Shape,
    ) -> (PathBuf, PluginManifest) {
        let mut extra = String::new();
        if let Some(p) = s.product {
            extra.push_str(&format!("product: \"{p}\"\n"));
        }
        if let Some(k) = s.kind {
            extra.push_str(&format!("kind: {k}\n"));
        }
        if s.clean {
            extra.push_str("remediate: {}\n");
        }
        if let Some(n) = s.network {
            extra.push_str(&format!("network: {n}\n"));
        }
        if let Some(t) = s.terms {
            extra.push_str(&format!("terms: {t}\n"));
        }
        let yaml = format!(
            "schema_version: 1\nid: {folder}\nversion: 0.2.0\nmin_core: \"1.0.0\"\n\
             platforms: [{platforms}]\nname: {{ ko: \"{name}\", en: \"x\" }}\n{extra}\
             references: [\"https://www.php.net/archive/2026.php\"]\n\
             scan_roots: [\"/opt\"]\nsubjects: [file]\ndetect:\n  - id: r\n    subject: file\n\
             \x20   where:\n      - {{ field: path, op: equals, value: \"/opt/x\" }}\n\
             verdict:\n  require: \"r\"\n"
        );
        let m: PluginManifest = serde_yaml_ng::from_str(&yaml).expect("시험 매니페스트");
        (PathBuf::from(folder), m)
    }

    const ALL: [Lang; 4] = [Lang::Ko, Lang::En, Lang::ZhCn, Lang::Ja];

    /// 묶음 표의 몸 줄마다 (이름, 하는 일, Windows, Linux) — '—' 는 0.
    fn grouped_rows(t: &str) -> Vec<(String, String, usize, usize)> {
        t.lines()
            .filter(|l| l.starts_with('|'))
            .skip(2)
            .map(|l| {
                let c: Vec<&str> = l.split('|').map(str::trim).collect();
                let n = |s: &str| s.parse().unwrap_or(0);
                (c[1].to_string(), c[2].to_string(), n(c[3]), n(c[4]))
            })
            .collect()
    }

    /// 2026-12-13 의 룰 27개(데이터 룰 빼고)의 갈래 — 시험대(`bench-scan-all.sh` build_pkg)가 복제하는 룰의 꼴.
    fn today_shapes() -> Vec<(&'static str, &'static str, &'static str, Shape)> {
        let check = |p: &'static str| Shape {
            product: Some(p),
            kind: Some("check"),
            ..Shape::default()
        };
        let malware = Shape::default();
        let clean = Shape {
            clean: true,
            ..Shape::default()
        };
        let net = |n: &'static str| Shape {
            kind: Some("check"),
            network: Some(n),
            // 서버 키 교환의 화면은 적용 · 미적용으로 말한다 — 린트가 terms: adoption 을 요구한다.
            terms: (n == "kex").then_some("adoption"),
            ..Shape::default()
        };
        vec![
            (
                "apache-http2-check-linux",
                "Apache HTTP/2 점검",
                "linux",
                check("Apache HTTP Server"),
            ),
            (
                "apache-http2-check-windows",
                "Apache HTTP/2 점검",
                "windows",
                check("Apache HTTP Server"),
            ),
            ("cwpdoor-1-check", "CWPdoor 점검", "linux", malware),
            ("cwpdoor-2-clean", "CWPdoor 제거", "linux", clean),
            ("ebury-check", "Ebury 점검", "linux", malware),
            (
                "edk2-pxe-check-linux",
                "EDK II PXE 점검",
                "linux",
                check("EDK II"),
            ),
            ("evilai-locust", "EvilAI(Locust) 제거", "windows", clean),
            (
                "java4shell-check-linux",
                "Java4Shell 점검",
                "linux",
                check("Java"),
            ),
            (
                "java4shell-check-windows",
                "Java4Shell 점검",
                "windows",
                check("Java"),
            ),
            (
                "log4j-check",
                "Log4j 점검",
                "windows, linux",
                check("Log4j"),
            ),
            (
                "nfs2root-check",
                "NFS2ROOT 점검",
                "linux",
                check("Linux kernel"),
            ),
            (
                "nginx2root-check-linux",
                "nginx2root 점검",
                "linux",
                check("nginx"),
            ),
            (
                "nginx2root-check-windows",
                "nginx2root 점검",
                "windows",
                check("nginx"),
            ),
            (
                "node2shell-check-linux",
                "Node2Shell 점검",
                "linux",
                check("Node.js"),
            ),
            (
                "node2shell-check-windows",
                "Node2Shell 점검",
                "windows",
                check("Node.js"),
            ),
            (
                "openssh-musl-check",
                "OpenSSH 점검",
                "linux",
                check("OpenSSH"),
            ),
            (
                "php-2026-11-check-linux",
                "PHP 11월 점검",
                "linux",
                check("PHP"),
            ),
            (
                "php-2026-11-check-windows",
                "PHP 11월 점검",
                "windows",
                check("PHP"),
            ),
            (
                "php-session-check-linux",
                "PHP 세션 점검",
                "linux",
                check("PHP"),
            ),
            (
                "php-session-check-windows",
                "PHP 세션 점검",
                "windows",
                check("PHP"),
            ),
            (
                "php2shell-check-linux",
                "PHP2Shell 점검",
                "linux",
                check("PHP"),
            ),
            (
                "php2shell-check-windows",
                "PHP2Shell 점검",
                "windows",
                check("PHP"),
            ),
            (
                "php2shell-url-check",
                "원격 점검",
                "windows, linux",
                net("url"),
            ),
            (
                "pqc-kex-check-linux",
                "PQC 점검",
                "linux",
                Shape {
                    terms: Some("adoption"),
                    ..check("OpenSSL · OpenSSH")
                },
            ),
            (
                "pqc-kex-remote-check",
                "PQC 원격 점검",
                "windows, linux",
                net("kex"),
            ),
            ("winwyvern-1-check", "WinWyvern 점검", "windows", malware),
            ("winwyvern-2-clean", "WinWyvern 제거", "windows", clean),
        ]
    }

    /// 25줄 이하인 동안 README 의 표는 룰마다의 표 그대로다 — 바이트까지(네 벌 · 25줄 경계 포함).
    #[test]
    fn the_readme_table_is_the_rule_table_while_it_fits() {
        let few = [
            rule("a-check-linux", "가 점검", "linux"),
            rule("a-check-windows", "가 점검", "windows"),
            rule("b-only-linux", "나 점검", "linux"),
        ];
        let exactly: Vec<_> = (0..LIMIT)
            .map(|i| rule(&format!("r{i:02}"), &format!("점검 {i:02}"), "linux"))
            .collect();
        assert_eq!(table_rows(&exactly), LIMIT);
        for lang in ALL {
            assert_eq!(readme_table(&few, lang), table_in(&few, lang));
            assert_eq!(readme_table(&exactly, lang), table_in(&exactly, lang));
        }
        // 한 줄 더하면 묶음 표다.
        let mut over = exactly.clone();
        over.push(rule("r99", "점검 99", "windows"));
        let t = readme_table(&over, Lang::Ko);
        assert_ne!(t, table_in(&over, Lang::Ko));
        assert!(
            t.starts_with("| 제품 · 종류 | 하는 일 | Windows | Linux |\n|---|---|---|---|\n"),
            "{t}"
        );
        // 제품이 없고 kind 도 없는 룰은 '악성코드 검사' 한 줄이다.
        assert_eq!(
            grouped_rows(&t),
            [(
                "악성코드 검사".to_string(),
                "찾기만 합니다".to_string(),
                1,
                25
            )]
        );
        assert!(
            t.ends_with("|\n\n룰마다 이름 · 버전 · 참고: [전체 목록](docs/threats.ko.md)\n"),
            "{t}"
        );
    }

    /// 시험대 꼴로 OS 당 300개 — 지금 룰을 복제해 id 앞 `bNNNN-` · 이름 끝 ` #i` · 제품은 그대로. 룰마다의 표는 600줄이
    /// 되지만 README 의 표는 묶음 14줄(종류 넷 — 치료 · 악성코드 검사 · 웹서버 주소 · 서버 키 교환 — + 제품 열)이고 칸의
    /// 합이 OS 마다 300 이다.
    #[test]
    fn three_hundred_rules_per_os_make_a_14_row_readme_table() {
        let shapes = today_shapes();
        let mut plugins = Vec::new();
        let mut i = 0;
        for os in ["windows", "linux"] {
            let pool: Vec<_> = shapes.iter().filter(|s| s.2.contains(os)).collect();
            for k in 0..300 {
                i += 1;
                let (id, name, _, shape) = pool[k % pool.len()];
                plugins.push(rule_with(
                    &format!("b{i:04}-{id}"),
                    &format!("{name} #{i}"),
                    os,
                    shape,
                ));
            }
        }
        plugins.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(table_rows(&plugins), 600);
        for lang in ALL {
            let t = readme_table(&plugins, lang);
            assert_eq!(body_lines(&t), 14, "{lang:?}\n{t}");
            let rows = grouped_rows(&t);
            assert_eq!(rows.iter().map(|r| r.2).sum::<usize>(), 300, "{t}");
            assert_eq!(rows.iter().map(|r| r.3).sum::<usize>(), 300, "{t}");
            assert!(t.ends_with(&format!("({})\n", full_list(lang))), "{t}");
        }
        let ko = grouped_rows(&readme_table(&plugins, Lang::Ko));
        let names: Vec<&str> = ko.iter().map(|r| r.0.as_str()).collect();
        assert_eq!(
            names,
            [
                "악성코드 치료",
                "악성코드 검사",
                "웹서버 주소 대상 네트워크 기반 점검",
                "서버 키 교환(PQC) 원격 점검",
                "Apache HTTP Server",
                "EDK II",
                "Java",
                "Linux kernel",
                "Log4j",
                "nginx",
                "Node.js",
                "OpenSSH",
                "OpenSSL · OpenSSH",
                "PHP",
            ]
        );
        assert_eq!(ko[2].1, Does::Network.text(Lang::Ko));
        assert_eq!(ko[3].1, Does::Network.text(Lang::Ko));
    }

    /// 제품이 300가지면 접는다 — 룰 수 합이 큰 24줄(같으면 앞 차례)을 원래 차례대로 두고 끝에 '그 밖 N개' · 칸 합은 룰 수.
    #[test]
    fn three_hundred_products_fold_into_25_rows() {
        let mut plugins = Vec::new();
        for i in 0..300 {
            let product: &'static str = Box::leak(format!("Product {i:03}").into_boxed_str());
            let s = Shape {
                product: Some(product),
                kind: Some("check"),
                ..Shape::default()
            };
            // 열에 하나는 두 OS 를 선언한다 — 무게 2.
            let os = if i % 10 == 0 {
                "windows, linux"
            } else {
                "linux"
            };
            plugins.push(rule_with(
                &format!("p{i:03}"),
                &format!("점검 {i:03}"),
                os,
                &s,
            ));
        }
        let t = readme_table(&plugins, Lang::Ko);
        let rows = grouped_rows(&t);
        assert_eq!(rows.len(), LIMIT, "{t}");
        // 무게 2 인 서른 줄 가운데 앞 24줄이 원래 차례로 남는다.
        let kept: Vec<String> = (0..24).map(|k| format!("Product {:03}", k * 10)).collect();
        assert_eq!(
            rows[..24].iter().map(|r| r.0.clone()).collect::<Vec<_>>(),
            kept
        );
        assert_eq!(
            rows[24],
            ("그 밖 276개".to_string(), "—".to_string(), 6, 276)
        );
        assert_eq!(rows.iter().map(|r| r.2).sum::<usize>(), 30);
        assert_eq!(rows.iter().map(|r| r.3).sum::<usize>(), 300);
        for (lang, more) in [
            (Lang::En, "| 276 more | — | 6 | 276 |"),
            (Lang::ZhCn, "| 其他 276 个 | — | 6 | 276 |"),
            (Lang::Ja, "| その他 276 件 | — | 6 | 276 |"),
        ] {
            let t = readme_table(&plugins, lang);
            assert_eq!(body_lines(&t), LIMIT);
            assert!(t.contains(&format!("{more}\n")), "{t}");
        }
    }

    /// 제품은 대소문자를 가리지 않고 묶고, 표시 이름은 처음 나온 룰(폴더 이름순)의 것이다. 하는 일이 다르면 줄도 다르다.
    /// 종류 줄은 릴리스 본문의 묶음 c1 ~ c6 차례로 제품 줄보다 먼저다 — 판정은 network(kex · url) → terms: adoption →
    /// remediate → kind: check → 그 밖 차례라 terms: adoption 을 함께 적는 서버 키 교환 룰은 c6 이다.
    #[test]
    fn products_group_ignoring_case_and_kinds_come_first() {
        let check = |p: &'static str| Shape {
            product: Some(p),
            kind: Some("check"),
            ..Shape::default()
        };
        let plugins = [
            rule_with("a-php", "가", "linux", &check("PHP")),
            rule_with("b-php", "나", "linux", &check("php")),
            rule_with("c-php", "다", "windows", &check("Php")),
            rule_with(
                "d-php-url",
                "라",
                "windows, linux",
                &Shape {
                    network: Some("url"),
                    ..check("php")
                },
            ),
            rule_with("e-apache", "마", "linux", &check("apache")),
            rule_with(
                "f-kex",
                "바",
                "windows",
                &Shape {
                    network: Some("kex"),
                    kind: Some("check"),
                    terms: Some("adoption"),
                    ..Shape::default()
                },
            ),
            rule_with(
                "g-vuln",
                "사",
                "linux",
                &Shape {
                    kind: Some("check"),
                    ..Shape::default()
                },
            ),
            rule_with("h-malware", "아", "windows", &Shape::default()),
            rule_with(
                "i-clean",
                "자",
                "windows",
                &Shape {
                    clean: true,
                    ..Shape::default()
                },
            ),
            rule_with(
                "j-adoption",
                "차",
                "linux",
                &Shape {
                    kind: Some("check"),
                    terms: Some("adoption"),
                    ..Shape::default()
                },
            ),
            rule_with(
                "k-url",
                "카",
                "windows, linux",
                &Shape {
                    kind: Some("check"),
                    network: Some("url"),
                    ..Shape::default()
                },
            ),
        ];
        let rows = grouped_rows(&grouped_table(&plugins, Lang::Ko));
        let want = [
            ("악성코드 치료", Does::Clean, 1, 0),
            ("악성코드 검사", Does::Check, 1, 0),
            ("취약한 버전 · 설정 검사", Does::Check, 0, 1),
            ("보안 설정 적용 점검", Does::Check, 0, 1),
            ("웹서버 주소 대상 네트워크 기반 점검", Does::Network, 1, 1),
            ("서버 키 교환(PQC) 원격 점검", Does::Network, 1, 0),
            ("apache", Does::Check, 0, 1),
            ("PHP", Does::Check, 1, 2),
            ("php", Does::Network, 1, 1),
        ];
        assert_eq!(
            rows,
            want.map(|(n, d, w, l)| (n.to_string(), d.text(Lang::Ko).to_string(), w, l))
        );
        // 다른 벌의 종류 줄 이름 — 영어는 릴리스 본문의 short_en 과 같다.
        for (lang, names) in [
            (
                Lang::En,
                [
                    "Malware treatment",
                    "Malware detection",
                    "Vulnerable version · setting checks",
                    "Security setting checks",
                    "Remote checks of a web server address",
                    "Server key exchange (PQC) remote check",
                ],
            ),
            (
                Lang::ZhCn,
                [
                    "恶意软件清除",
                    "恶意软件检测",
                    "易受攻击的版本 · 设置检查",
                    "安全设置应用检查",
                    "针对网页服务器地址的远程检查",
                    "服务器密钥交换（PQC）远程检查",
                ],
            ),
            (
                Lang::Ja,
                [
                    "マルウェア駆除",
                    "マルウェア検出",
                    "脆弱なバージョン · 設定の確認",
                    "セキュリティ設定の適用確認",
                    "Webサーバーのアドレスに対するリモート確認",
                    "サーバー鍵交換（PQC）のリモート確認",
                ],
            ),
        ] {
            let got = grouped_rows(&grouped_table(&plugins, lang));
            assert_eq!(
                got[..6].iter().map(|r| r.0.as_str()).collect::<Vec<_>>(),
                names,
                "{lang:?}"
            );
            assert_eq!(got[7].1, Does::Check.text(lang), "{lang:?}");
        }
    }

    /// 같은 점검의 OS 짝은 **한 줄**이고, 그 OS 의 칸에 폴더가 선다 (2026-11-11 결정 26).
    #[test]
    fn one_check_on_two_systems_is_one_row() {
        let t = table(&[
            rule("a-check-linux", "가 점검", "linux"),
            rule("a-check-windows", "가 점검", "windows"),
            rule("b-only-linux", "나 점검", "linux"),
            rule("c-both", "다 점검", "windows, linux"),
            rule("d-only-windows", "라 점검", "windows"),
        ]);
        let lines: Vec<&str> = t.lines().collect();
        assert_eq!(lines[0], "| 룰 | 하는 일 | Windows | Linux | 참고 |", "{t}");
        // 머리 두 줄 + 점검 넷 — 다섯 룰이 넷이 된다.
        assert_eq!(lines.len(), 2 + 4, "{t}");
        assert!(
            lines[2].starts_with(
                "| 가 점검 | 찾기만 합니다 | `a-check-windows` 0.2.0 | `a-check-linux` 0.2.0 |"
            ),
            "{t}"
        );
        // 매니페스트 하나가 두 OS 를 선언하면 두 칸에 같은 폴더다.
        assert!(
            lines[3].contains("| `c-both` 0.2.0 | `c-both` 0.2.0 |"),
            "{t}"
        );
        assert!(lines[4].contains("| `d-only-windows` 0.2.0 | — |"), "{t}");
        // Windows 에 없는 줄은 뒤로 — 그 안은 처음 나온 차례.
        assert!(
            lines[5].contains("| 나 점검 | 찾기만 합니다 | — | `b-only-linux` 0.2.0 |"),
            "{t}"
        );
    }

    /// 데이터 룰은 위협이 아니다 — 표에 서지 않는다(꾸러미에는 `--dirs` 로 들어간다 · 코어 1.12.0).
    #[test]
    fn a_data_rule_is_not_a_row() {
        let yaml = "schema_version: 1\nid: e-data\nversion: 1.0.0\nmin_core: \"1.12.0\"\n\
                    platforms: [windows, linux]\nkind: data\nname: { ko: \"기준\", en: \"x\" }\n\
                    scan_roots: []\nsubjects: []\ndetect: []\n";
        let data: PluginManifest = serde_yaml_ng::from_str(yaml).expect("데이터 룰");
        assert!(!listed(&data));
        let with = table(&[
            rule("a-check-linux", "가 점검", "linux"),
            (PathBuf::from("e-data"), data),
        ]);
        let without = table(&[rule("a-check-linux", "가 점검", "linux")]);
        assert_eq!(with, without);
    }

    /// 업데이트 내역의 위협 차례 — 표의 줄 차례 그대로이고, 줄마다 그 줄에 선 룰의 id 다.
    #[test]
    fn the_order_names_each_row_with_its_rules() {
        let o = order(&[
            rule("a-check-linux", "가 점검", "linux"),
            rule("a-check-windows", "가 점검", "windows"),
            rule("b-only-linux", "나 점검", "linux"),
        ]);
        assert_eq!(o.len(), 2);
        assert_eq!(o[0].name, "가 점검");
        assert_eq!(o[0].name_en, "x");
        assert_eq!(o[0].ids, vec!["a-check-linux", "a-check-windows"]);
        assert_eq!(o[1].name, "나 점검");
    }

    #[test]
    fn the_section_is_between_the_two_marks() {
        let r = format!("앞\n{BEGIN}\n표\n{END}\n뒤\n");
        let (s, e) = section(&r, "README.md").expect("구간");
        assert_eq!(&r[s..e], "\n표\n");
        assert!(section("표지 없음", "README.ja.md")
            .unwrap_err()
            .contains("README.ja.md"));
        assert_eq!(
            replace(&r, "README.md", "새 표\n").expect("갈아 끼움"),
            format!("앞\n{BEGIN}\n새 표\n{END}\n뒤\n")
        );
    }

    /// README 벌마다 그 말의 머리 · 하는 일 — 이름은 한국어 벌만 한국어, 나머지는 영어(E3). 칸의 차례와 줄은 같다.
    #[test]
    fn each_readme_gets_the_table_in_its_language() {
        let plugins = [
            rule("a-check-linux", "가 점검", "linux"),
            rule("a-check-windows", "가 점검", "windows"),
        ];
        let ko = table_in(&plugins, Lang::Ko);
        assert!(ko.contains("| 가 점검 | 찾기만 합니다 |"), "{ko}");
        let en = table_in(&plugins, Lang::En);
        assert!(
            en.starts_with("| Rule | What it does | Windows | Linux | Reference |"),
            "{en}"
        );
        assert!(
            en.contains("| x | Finds only | `a-check-windows` 0.2.0 | `a-check-linux` 0.2.0 |"),
            "{en}"
        );
        let zh = table_in(&plugins, Lang::ZhCn);
        assert!(zh.contains("| x | 仅查找 |"), "{zh}");
        let ja = table_in(&plugins, Lang::Ja);
        assert!(ja.contains("| x | 検出のみ |"), "{ja}");
        for t in [&en, &zh, &ja] {
            assert_eq!(t.lines().count(), ko.lines().count());
        }
        assert_eq!(
            READMES[0],
            ("README.md", Lang::En),
            "GitHub 첫 화면은 영어 벌이다"
        );
    }
}
