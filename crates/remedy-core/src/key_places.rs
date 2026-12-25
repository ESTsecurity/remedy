//! **API 키 · 토큰 · SSH 키가 저장되는 위치** (코어 1.40.0).
//!
//! 정보 탈취 악성코드를 찾은 뒤 사람이 바꿀 키가 어디에 있는지 알려 주는 화면의 재료다. 룰은 켜기만 하고
//! (`key_places: true`) 위치 표는 여기 한 벌이다.
//!
//! # 하지 않는 것
//!
//! - **키 파일을 열지 않는다.** 폴더 목록에 그 이름이 있는지만 본다([`NamesRead`] — 내용을 읽는 능력이 없다).
//! - **값을 돌려주지 않는다.** 환경 변수는 이름만이다.
//! - **빠져나갔는지 말하지 않는다.** 파일이 있다는 것만 안다. 없다는 것도 '쓰지 않는다' 는 뜻이 아니다 — 같은 도구가
//!   Windows 자격 증명 관리자에 저장하는 때가 있다(GitHub CLI · Docker 의 기본값).
//! - **링크를 따라가지 않는다.** 네트워크 공유로 이어졌으면 묻는 것만으로 그 서버에 연결된다. 링크인 폴더는 보지 못한
//!   위치로 낸다.
//!
//! Windows 만이다. 공개된 분석에 Linux 에서 자격 증명을 훔친 위협이 나오면 그때 표를 더한다.

use remedy_platform::read::{
    EnvRead, ExpandRoots, NameItem, NameKind, Names, NamesRead, RegistryRead,
};
use remedy_sdk::sid::is_person_sid;
use std::collections::BTreeMap;

/// 키의 종류 — 화면이 이 차례로 늘어놓는다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Ai,
    Source,
    Cloud,
    Package,
    Docker,
    Ssh,
}

impl Kind {
    pub const ALL: [Kind; 6] = [
        Kind::Ai,
        Kind::Source,
        Kind::Cloud,
        Kind::Package,
        Kind::Docker,
        Kind::Ssh,
    ];

    /// 키를 저장하는 파일이 표에 있는 종류인가 — 찾지 못했을 때 어느 묶음에 적을지 가른다.
    pub fn has_store(self) -> bool {
        PLACES
            .iter()
            .any(|p| p.kind == self && p.holds == Holds::Key)
    }
}

/// 그 파일이 키를 담는가.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holds {
    /// 키를 저장하는 파일이다.
    Key,
    /// 설정 파일이다 — 키를 적어 두었을 수도, 아닐 수도 있다.
    Maybe,
}

struct Place {
    kind: Kind,
    holds: Holds,
    /// 사용자 폴더 아래의 경로. 마지막 칸만 `*.확장자` 를 쓸 수 있다.
    path: &'static str,
}

const fn key(kind: Kind, path: &'static str) -> Place {
    Place {
        kind,
        holds: Holds::Key,
        path,
    }
}

const fn maybe(kind: Kind, path: &'static str) -> Place {
    Place {
        kind,
        holds: Holds::Maybe,
        path,
    }
}

/// 볼 위치. **공식 문서 · 소스에서 확인한 자리만** 넣는다(2026-12-25 에 모두 다시 대조했다). 공식 문서가 없는 자리(Cursor 의
/// `state.vscdb`)는 넣지 않는다. 곧 만료되는 임시 자격(`.aws\sso\cache`)과 공개 키(`*.pub`) · 보안 키에 묶인
/// SSH 키(`id_*_sk`)도 넣지 않는다.
const PLACES: &[Place] = &[
    // code.claude.com/docs/en/authentication
    key(Kind::Ai, r".claude\.credentials.json"),
    // platform.claude.com/docs/en/manage-claude/wif-reference
    key(Kind::Ai, r"AppData\Roaming\Anthropic\credentials\*.json"),
    // learn.chatgpt.com/docs/auth
    key(Kind::Ai, r".codex\auth.json"),
    // github.com/google-gemini/gemini-cli packages/core/src/config/storage.ts
    key(Kind::Ai, r".gemini\oauth_creds.json"),
    // docs.cline.bot/getting-started/config · cline/cline storage-context.ts
    key(Kind::Ai, r".cline\data\settings\providers.json"),
    key(Kind::Ai, r".cline\data\secrets.json"),
    // huggingface.co/docs/huggingface_hub/package_reference/environment_variables · huggingface_hub utils/_auth.py
    key(Kind::Ai, r".cache\huggingface\token"),
    key(Kind::Ai, r".cache\huggingface\stored_tokens"),
    // git-scm.com/docs/git-credential-store
    key(Kind::Source, r".git-credentials"),
    key(Kind::Source, r".config\git\credentials"),
    // docs.aws.amazon.com/sdkref/latest/guide/file-location.html
    key(Kind::Cloud, r".aws\credentials"),
    // docs.cloud.google.com/docs/authentication/application-default-credentials · sdk/docs/authorizing
    key(
        Kind::Cloud,
        r"AppData\Roaming\gcloud\application_default_credentials.json",
    ),
    key(Kind::Cloud, r"AppData\Roaming\gcloud\credentials.db"),
    // learn.microsoft.com/windows-server/administration/openssh/openssh_keymanagement · PowerShell/openssh-portable pathnames.h
    key(Kind::Ssh, r".ssh\id_ed25519"),
    key(Kind::Ssh, r".ssh\id_ecdsa"),
    key(Kind::Ssh, r".ssh\id_rsa"),
    key(Kind::Ssh, r".ssh\id_mldsa44_ed25519"),
    // code.claude.com/docs/en/settings · mcp
    maybe(Kind::Ai, r".claude.json"),
    maybe(Kind::Ai, r".claude\settings.json"),
    maybe(Kind::Ai, r".codex\config.toml"),
    // cursor.com/docs/mcp
    maybe(Kind::Ai, r".cursor\mcp.json"),
    // geminicli.com/docs/get-started/authentication
    maybe(Kind::Ai, r".gemini\.env"),
    // docs.openclaw.ai/help/environment · gateway/configuration
    maybe(Kind::Ai, r".openclaw\.env"),
    maybe(Kind::Ai, r".openclaw\openclaw.json"),
    // cli.github.com/manual/gh_auth_login
    maybe(Kind::Source, r"AppData\Roaming\GitHub CLI\hosts.yml"),
    // kubernetes.io/docs/tasks/tools/install-kubectl-windows
    maybe(Kind::Cloud, r".kube\config"),
    // docs.npmjs.com/cli/configuring-npm/npmrc
    maybe(Kind::Package, r".npmrc"),
    // packaging.python.org/en/latest/specifications/pypirc
    maybe(Kind::Package, r".pypirc"),
    // docs.docker.com/reference/cli/docker/login
    maybe(Kind::Docker, r".docker\config.json"),
];

/// 시스템 환경 변수의 자리. 사용자의 것은 `HKU\<SID>\Environment` 다(learn.microsoft.com
/// windows/win32/procthread/environment-variables · dotnet/api/system.environmentvariabletarget).
const SYSTEM_ENV: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

/// 키를 담는 환경 변수 이름인가 — 널리 쓰는 꼴 둘과, 그 꼴이 아닌 AWS 의 이름 둘.
fn is_key_name(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    n.ends_with("_API_KEY")
        || n.ends_with("_TOKEN")
        || matches!(n.as_str(), "AWS_ACCESS_KEY_ID" | "AWS_SECRET_ACCESS_KEY")
}

/// 사용자 폴더의 목록이 든 자리 — 하나도 얻지 못했을 때 보지 못한 위치로 적는다.
const PROFILE_LIST: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

/// 찾은 위치 — **이름뿐이다.** 값을 담을 칸이 없다.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyPlaces {
    /// 키를 저장하는 파일.
    pub stores: BTreeMap<Kind, Vec<String>>,
    /// 키를 적어 두었을 수 있는 설정 파일.
    pub settings: BTreeMap<Kind, Vec<String>>,
    pub env: Vec<EnvNames>,
    /// 보지 못한 자리 — 열리지 않은 폴더 · 다른 곳으로 이어진 링크 · 검사에 넣지 못한 계정.
    pub unopened: Vec<String>,
}

/// 한 사용자(또는 시스템)의 환경 변수 이름.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvNames {
    /// 사용자 폴더의 이름. 시스템 환경 변수는 `None` 이다.
    pub owner: Option<String>,
    pub names: Vec<String>,
}

impl KeyPlaces {
    /// 파일도 환경 변수도 찾지 못했다.
    pub fn is_empty(&self) -> bool {
        self.stores.is_empty() && self.settings.is_empty() && self.env.is_empty()
    }
}

/// 이 PC 에서 찾는다. 이 화면이 없는 OS 에서는 `None` 이다.
pub fn find() -> Option<KeyPlaces> {
    if !cfg!(windows) {
        return None;
    }
    remedy_platform::live().map(|b| find_with(&b))
}

fn find_with<B: ExpandRoots + NamesRead + RegistryRead + EnvRead>(b: &B) -> KeyPlaces {
    let mut out = KeyPlaces::default();
    // `%ALLUSERPROFILES%` — 지금 실행한 사용자 하나가 아니라 이 PC 의 모든 사용자다(`%USERPROFILE%` 는 하나뿐이다).
    let homes = b.expand_roots("%ALLUSERPROFILES%", false);
    // 폴더 하나를 한 번만 연다 — `.ssh` 의 이름 넷은 목록 하나로 답한다.
    let mut seen = Listings::new(b);
    for home in &homes.roots {
        for p in PLACES {
            match seen.look(home, p.path) {
                Look::Found(path) => {
                    let group = match p.holds {
                        Holds::Key => &mut out.stores,
                        Holds::Maybe => &mut out.settings,
                    };
                    group.entry(p.kind).or_default().push(path);
                }
                Look::Absent => {}
                Look::Unopened(path) => push_once(&mut out.unopened, path),
            }
        }
    }
    // 사용자 폴더를 하나도 얻지 못했으면 아무 파일도 보지 않은 것이다 — '못 찾음' 만 적으면 다 본 것으로 읽힌다.
    if homes.roots.is_empty() {
        push_once(&mut out.unopened, PROFILE_LIST.to_string());
    }
    for a in homes.unseen_accounts {
        push_once(&mut out.unopened, a);
    }
    out.env = env_names(b, &mut out.unopened);
    out
}

/// 로그온한 사용자와 시스템의 환경 변수 이름. 로그온하지 않은 사용자의 것은 하이브가 열려 있지 않아 보지 못한다.
fn env_names<B: NamesRead + RegistryRead + EnvRead>(
    b: &B,
    unopened: &mut Vec<String>,
) -> Vec<EnvNames> {
    let sids = b.subkeys("HKU").unwrap_or_else(|_| {
        push_once(unopened, "HKU".to_string());
        Vec::new()
    });
    let users = sids
        .iter()
        .filter(|s| is_person_sid(s) && !s.ends_with("_Classes"))
        .map(|sid| {
            let dir = b.profile_of(sid);
            let name = dir
                .as_deref()
                .and_then(|d| d.rsplit('\\').find(|x| !x.is_empty()))
                .unwrap_or(sid);
            (Some(name.to_string()), format!(r"HKU\{sid}\Environment"))
        });
    let mut out = Vec::new();
    for (owner, key) in users.chain([(None, SYSTEM_ENV.to_string())]) {
        match b.value_names(&key) {
            Ok(mut names) => {
                names.retain(|n| is_key_name(n));
                if !names.is_empty() {
                    out.push(EnvNames { owner, names });
                }
            }
            Err(_) => push_once(unopened, key),
        }
    }
    out
}

fn push_once(v: &mut Vec<String>, s: String) {
    if !v.contains(&s) {
        v.push(s);
    }
}

enum Look {
    Found(String),
    Absent,
    /// 여기서 더 내려가지 못했다 — 그 폴더의 경로다.
    Unopened(String),
}

/// 폴더 목록을 기억해 두는 읽기.
struct Listings<'a, B> {
    b: &'a B,
    cache: BTreeMap<String, Names>,
}

impl<'a, B: NamesRead> Listings<'a, B> {
    fn new(b: &'a B) -> Self {
        Self {
            b,
            cache: BTreeMap::new(),
        }
    }

    /// `home` 아래의 `path` 가 있는가 — 사용자 폴더부터 한 칸씩 목록으로 내려간다. 파일은 열지 않는다.
    fn look(&mut self, home: &str, path: &str) -> Look {
        let mut dir = home.trim_end_matches('\\').to_string();
        let mut parts = path.split('\\').peekable();
        while let Some(part) = parts.next() {
            let b = self.b;
            let names = self
                .cache
                .entry(dir.clone())
                .or_insert_with(|| b.names_in(&dir));
            let items = match names {
                Names::Found(items) => items,
                Names::Absent => return Look::Absent,
                Names::Unreadable => return Look::Unopened(dir),
            };
            if parts.peek().is_none() {
                return match last_part(items, part) {
                    Some(name) => Look::Found(format!("{dir}\\{name}")),
                    None => Look::Absent,
                };
            }
            match items.iter().find(|i| i.name.eq_ignore_ascii_case(part)) {
                Some(i) => {
                    dir = format!("{dir}\\{}", i.name);
                    match i.kind {
                        NameKind::Dir => {}
                        NameKind::Link => return Look::Unopened(dir),
                        NameKind::File => return Look::Absent,
                    }
                }
                None => return Look::Absent,
            }
        }
        Look::Absent
    }
}

/// 마지막 칸 — 맞는 파일이 있으면 화면에 적을 이름. `*.json` 은 몇 개든 그 꼴 그대로 한 줄이다(파일마다 적으면 화면이
/// 파일 수만큼 길어진다). **크기 0 은 없는 것이다** — `git credential-store` 는 로그아웃해도 빈 파일을 남긴다. 파일을
/// 가리키는 링크는 있는 것으로 적는다(가리키는 곳은 묻지 않는다).
fn last_part(items: &[NameItem], part: &str) -> Option<String> {
    let there = |i: &&NameItem| i.kind != NameKind::Dir && !i.empty;
    if let Some(ext) = part.strip_prefix('*') {
        let ends = |n: &str| {
            n.len() > ext.len()
                && n.is_char_boundary(n.len() - ext.len())
                && n[n.len() - ext.len()..].eq_ignore_ascii_case(ext)
        };
        return items
            .iter()
            .filter(there)
            .any(|i| ends(&i.name))
            .then(|| part.to_string());
    }
    items
        .iter()
        .filter(there)
        .find(|i| i.name.eq_ignore_ascii_case(part))
        .map(|i| i.name.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use remedy_platform::read::{RegValue, RootExpansion};
    use remedy_platform::PlatformError;
    use std::cell::RefCell;

    /// 가짜 PC — 폴더 목록과 레지스트리 이름만 안다. 파일 내용을 읽는 함수가 없어 읽을 수도 없다.
    #[derive(Default)]
    struct Pc {
        homes: Vec<String>,
        unseen: Vec<String>,
        /// 있는 파일의 전체 경로와 크기.
        files: Vec<(String, u64)>,
        /// 링크의 전체 경로.
        links: Vec<String>,
        locked: Vec<String>,
        /// (키, 값 이름들).
        reg: Vec<(String, Vec<&'static str>)>,
        locked_keys: Vec<String>,
        listed: RefCell<Vec<String>>,
    }

    impl Pc {
        fn with(homes: &[&str], files: &[&str]) -> Self {
            Self {
                homes: homes.iter().map(|h| format!(r"C:\Users\{h}")).collect(),
                files: files
                    .iter()
                    .map(|f| (format!(r"C:\Users\{f}"), 10))
                    .collect(),
                ..Default::default()
            }
        }
    }

    impl ExpandRoots for Pc {
        fn expand_roots(&self, root: &str, _: bool) -> RootExpansion {
            assert_eq!(root, "%ALLUSERPROFILES%");
            RootExpansion {
                roots: self.homes.clone(),
                unseen_accounts: self.unseen.clone(),
                ..Default::default()
            }
        }
    }

    impl NamesRead for Pc {
        fn names_in(&self, dir: &str) -> Names {
            self.listed.borrow_mut().push(dir.to_string());
            if self.locked.iter().any(|l| l == dir) {
                return Names::Unreadable;
            }
            let under = |p: &str| p.strip_prefix(&format!("{dir}\\")).map(str::to_string);
            let mut items: Vec<NameItem> = Vec::new();
            let mut add = |name: String, kind, empty| {
                if !items.iter().any(|i| i.name == name) {
                    items.push(NameItem { name, kind, empty });
                }
            };
            for l in &self.links {
                if let Some(rest) = under(l).filter(|r| !r.contains('\\')) {
                    add(rest, NameKind::Link, false);
                }
            }
            for (f, size) in &self.files {
                match under(f) {
                    Some(rest) => match rest.split_once('\\') {
                        Some((d, _)) => add(d.to_string(), NameKind::Dir, false),
                        None => add(rest, NameKind::File, *size == 0),
                    },
                    None => continue,
                }
            }
            for l in &self.locked {
                if let Some(rest) = under(l) {
                    let first = rest.split('\\').next().unwrap_or_default();
                    add(first.to_string(), NameKind::Dir, false);
                }
            }
            if items.is_empty() && !self.homes.iter().any(|h| h == dir) {
                return Names::Absent;
            }
            Names::Found(items)
        }

        fn value_names(&self, key: &str) -> Result<Vec<String>, PlatformError> {
            if self.locked_keys.iter().any(|k| k == key) {
                return Err(PlatformError::Unsupported("locked"));
            }
            Ok(self
                .reg
                .iter()
                .filter(|(k, _)| k == key)
                .flat_map(|(_, v)| v.iter().map(|s| s.to_string()))
                .collect())
        }
    }

    impl RegistryRead for Pc {
        fn value(&self, _: &str, _: &str) -> Result<Option<RegValue>, PlatformError> {
            panic!("값을 읽지 않는다")
        }
        fn subkeys(&self, key: &str) -> Result<Vec<String>, PlatformError> {
            assert_eq!(key, "HKU");
            if self.locked_keys.iter().any(|k| k == key) {
                return Err(PlatformError::Unsupported("locked"));
            }
            Ok(self
                .reg
                .iter()
                .filter_map(|(k, _)| k.strip_prefix(r"HKU\"))
                .filter_map(|r| r.split('\\').next())
                .flat_map(|s| [s.to_string(), format!("{s}_Classes")])
                .collect())
        }
        fn values(&self, _: &str) -> Result<Vec<(String, RegValue)>, PlatformError> {
            panic!("값을 읽지 않는다")
        }
        fn key_exists(&self, _: &str) -> bool {
            panic!("묻지 않는다")
        }
    }

    impl EnvRead for Pc {
        fn expand(&self, s: &str) -> String {
            s.to_string()
        }
        fn profile_of(&self, principal: &str) -> Option<String> {
            match principal {
                "S-1-5-21-1-2-3-1001" => Some(r"C:\Users\alice".into()),
                "S-1-12-1-4-5-6-7" => Some(r"C:\Users\bob".into()),
                _ => None,
            }
        }
    }

    #[test]
    fn files_go_to_their_group_and_kind_for_every_user() {
        let pc = Pc::with(
            &["alice", "bob"],
            &[
                r"alice\.claude\.credentials.json",
                r"alice\.claude\settings.json",
                r"alice\.ssh\id_ed25519",
                r"alice\.ssh\id_ed25519.pub",
                r"alice\.npmrc",
                r"bob\.ssh\id_rsa",
                r"bob\.ssh\known_hosts",
            ],
        );
        let k = find_with(&pc);
        assert_eq!(
            k.stores,
            BTreeMap::from([
                (
                    Kind::Ai,
                    vec![r"C:\Users\alice\.claude\.credentials.json".into()]
                ),
                (
                    Kind::Ssh,
                    vec![
                        r"C:\Users\alice\.ssh\id_ed25519".into(),
                        r"C:\Users\bob\.ssh\id_rsa".into()
                    ]
                ),
            ])
        );
        assert_eq!(
            k.settings,
            BTreeMap::from([
                (
                    Kind::Ai,
                    vec![r"C:\Users\alice\.claude\settings.json".into()]
                ),
                (Kind::Package, vec![r"C:\Users\alice\.npmrc".into()]),
            ])
        );
        assert!(k.env.is_empty() && k.unopened.is_empty(), "{k:?}");
        assert!(!k.is_empty());
    }

    /// 표의 모든 줄이 실제로 찾아진다 — 오타 난 묶음 · 구분자 하나로 그 위치가 조용히 빠지지 않게.
    #[test]
    fn every_place_in_the_table_is_found_when_it_exists() {
        for p in PLACES {
            let file = p.path.replace('*', "default");
            let pc = Pc::with(&["alice"], &[&format!(r"alice\{file}")]);
            let k = find_with(&pc);
            let (here, other) = match p.holds {
                Holds::Key => (&k.stores, &k.settings),
                Holds::Maybe => (&k.settings, &k.stores),
            };
            assert_eq!(
                here.get(&p.kind),
                Some(&vec![format!(r"C:\Users\alice\{}", p.path)]),
                "{}",
                p.path
            );
            assert!(other.is_empty(), "{}", p.path);
        }
    }

    #[test]
    fn an_empty_file_and_a_folder_with_the_name_are_not_places() {
        let mut pc = Pc::with(&["alice"], &[r"alice\.kube\config\cache.json"]);
        pc.files
            .push((r"C:\Users\alice\.git-credentials".into(), 0));
        assert!(find_with(&pc).is_empty());
    }

    /// 여러 파일을 뜻하는 칸은 몇 개든 한 줄이다.
    #[test]
    fn a_folder_full_of_credentials_is_one_line() {
        let pc = Pc::with(
            &["alice"],
            &[
                r"alice\AppData\Roaming\Anthropic\credentials\a.json",
                r"alice\AppData\Roaming\Anthropic\credentials\b.JSON",
                r"alice\AppData\Roaming\Anthropic\credentials\readme.txt",
            ],
        );
        assert_eq!(
            find_with(&pc).stores[&Kind::Ai],
            [r"C:\Users\alice\AppData\Roaming\Anthropic\credentials\*.json"]
        );
    }

    /// 이름은 대소문자를 가리지 않고, 화면에는 디스크의 표기를 적는다.
    #[test]
    fn names_match_without_case_and_keep_the_spelling_on_disk() {
        let pc = Pc::with(&["alice"], &[r"alice\.AWS\Credentials"]);
        assert_eq!(
            find_with(&pc).stores[&Kind::Cloud],
            [r"C:\Users\alice\.AWS\Credentials"]
        );
    }

    /// 열리지 않는 폴더 · 링크인 폴더 · 넣지 못한 계정은 '없다' 가 아니라 보지 못한 위치다.
    #[test]
    fn what_could_not_be_opened_is_said() {
        let mut pc = Pc::with(&["alice", "bob"], &[r"alice\.npmrc"]);
        pc.locked = vec![r"C:\Users\alice\.ssh".into(), r"C:\Users\bob".into()];
        pc.links = vec![r"C:\Users\alice\.aws".into()];
        pc.unseen = vec![r"D:\homes\u65".into()];
        let k = find_with(&pc);
        assert_eq!(
            k.unopened,
            [
                r"C:\Users\alice\.aws",
                r"C:\Users\alice\.ssh",
                r"C:\Users\bob",
                r"D:\homes\u65"
            ]
        );
        assert_eq!(k.settings.len(), 1);
        assert!(
            !pc.listed.borrow().iter().any(|d| d.ends_with(".aws")),
            "링크를 따라갔다"
        );
    }

    #[test]
    fn no_user_folder_at_all_is_said() {
        let k = find_with(&Pc::default());
        assert_eq!(k.unopened, [PROFILE_LIST]);
        assert!(k.is_empty());
    }

    /// 파일을 가리키는 링크는 그 자리에 있는 것으로 적는다.
    #[test]
    fn a_link_with_the_file_name_is_a_place() {
        let mut pc = Pc::with(&["alice"], &[r"alice\.ssh\config"]);
        pc.links = vec![r"C:\Users\alice\.ssh\id_rsa".into()];
        assert_eq!(
            find_with(&pc).stores[&Kind::Ssh],
            [r"C:\Users\alice\.ssh\id_rsa"]
        );
    }

    /// 폴더 하나는 한 번만 연다.
    #[test]
    fn one_folder_is_listed_once() {
        let pc = Pc::with(&["alice"], &[r"alice\.ssh\id_rsa", r"alice\.claude\x"]);
        find_with(&pc);
        let listed = pc.listed.borrow();
        let mut once = listed.clone();
        once.sort();
        once.dedup();
        assert_eq!(once.len(), listed.len(), "{listed:?}");
    }

    #[test]
    fn environment_variables_are_names_of_logged_on_users_and_the_system() {
        let mut pc = Pc::with(&["alice"], &[]);
        pc.reg = vec![
            (
                r"HKU\S-1-5-21-1-2-3-1001\Environment".into(),
                vec!["Path", "OPENAI_API_KEY", "TEMP"],
            ),
            (
                r"HKU\S-1-12-1-4-5-6-7\Environment".into(),
                vec!["GH_TOKEN", "aws_access_key_id"],
            ),
            (r"HKU\S-1-5-18\Environment".into(), vec!["X_TOKEN"]),
            (r"HKU\.DEFAULT\Environment".into(), vec!["Y_TOKEN"]),
            (SYSTEM_ENV.into(), vec!["ComSpec", "HF_TOKEN"]),
        ];
        let k = find_with(&pc);
        assert_eq!(
            k.env,
            [
                EnvNames {
                    owner: Some("alice".into()),
                    names: vec!["OPENAI_API_KEY".into()]
                },
                EnvNames {
                    owner: Some("bob".into()),
                    names: vec!["GH_TOKEN".into(), "aws_access_key_id".into()]
                },
                EnvNames {
                    owner: None,
                    names: vec!["HF_TOKEN".into()]
                },
            ]
        );
        assert!(k.unopened.is_empty() && !k.is_empty());
    }

    #[test]
    fn an_environment_that_could_not_be_read_is_said() {
        let mut pc = Pc::with(&["alice"], &[]);
        pc.locked_keys = vec!["HKU".into(), SYSTEM_ENV.into()];
        let k = find_with(&pc);
        assert_eq!(k.unopened, ["HKU", SYSTEM_ENV]);
        assert!(k.is_empty());
    }

    /// 정한 이름은 모두 든다 — 두 꼴로 줄여 적었으므로 목록을 여기서 확인한다.
    #[test]
    fn well_known_names_are_keys_and_ordinary_names_are_not() {
        for n in [
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "OPENAI_API_KEY",
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
            "GH_TOKEN",
            "GITHUB_TOKEN",
            "GITLAB_TOKEN",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "NPM_TOKEN",
            "HF_TOKEN",
            "OPENROUTER_API_KEY",
            "XAI_API_KEY",
            "CARGO_REGISTRY_TOKEN",
        ] {
            assert!(is_key_name(n), "{n}");
        }
        for n in ["Path", "TEMP", "TOKENS", "API_KEY_FILE", "OneDrive", ""] {
            assert!(!is_key_name(n), "{n}");
        }
    }

    /// 어느 묶음에 '못 찾음' 을 적을지 — 저장하는 파일이 표에 있는 종류와 없는 종류.
    #[test]
    fn kinds_with_and_without_a_store() {
        let with: Vec<Kind> = Kind::ALL.into_iter().filter(|k| k.has_store()).collect();
        assert_eq!(with, [Kind::Ai, Kind::Source, Kind::Cloud, Kind::Ssh]);
    }

    /// 실제 PC 에서 돌아도 멈추지 않는다 — 찾은 것이 무엇인지는 PC 마다 달라 묻지 않는다.
    #[test]
    fn it_runs_on_this_machine() {
        assert_eq!(find().is_some(), cfg!(windows));
    }
}
