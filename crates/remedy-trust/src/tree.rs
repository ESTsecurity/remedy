//! 플러그인 디렉터리를 읽어 매니페스트 입력을 만든다.
//!
//! # 이것은 판정이 아니다
//!
//! 크레이트 문서가 말하는 "파일을 읽지 않는다" 는 **판정 함수**
//! (`verify_manifest` · `check_tree`)에 대한 것이다. 여기 있는 것은 그
//! 판정에 넣을 입력을 만드는 편의 함수다.
//!
//! **그런데도 같은 크레이트에 둔다.** 서명하는 쪽(`xtask`)과 검증하는
//! 쪽(CLI)이 트리를 다르게 읽으면 — 한쪽이 숨김 파일을 빼거나 심볼릭 링크를
//! 따라가면 — 정직하게 서명한 플러그인이 검증에서 떨어지거나, 더 나쁘게는
//! 서명이 덮지 못한 파일이 생긴다. 읽는 규칙은 한 곳에만 있어야 한다.
//!
//! # 확인한 바이트를 그대로 쓴다 — [`SignedDir`]
//!
//! [`collect`] 는 해시만 남기고 바이트를 버린다. 확인한 뒤 그 파일을 다시 읽어 쓰면, 쓰는 바이트는 확인한
//! 바이트가 아니다. [`SignedDir::open`] 은 같은 걷기 규칙으로 폴더를 읽되 **서명 목록의 파일을 한 번만 읽고**,
//! 그 버퍼로 해시를 내어 대조한 뒤 그 버퍼를 돌려준다. 확인한 뒤에는 디스크를 다시 읽지 않는다.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use remedy_sdk::i18n::Text;

use crate::{Anchor, TrustError, TrustedComment};

/// 서명 대상 목록 파일의 이름.
pub const MANIFEST_NAME: &str = "MANIFEST";

/// 그 서명 파일의 이름. minisign 관례(`<파일>.minisig`)를 따른다 — 외부
/// `minisign` 명령으로도 확인할 수 있어야 한다.
pub const SIGNATURE_NAME: &str = "MANIFEST.minisig";

#[derive(Debug)]
pub enum TreeError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    /// 심볼릭 링크. 따라가면 서명이 트리 밖 내용을 덮게 되고, 따라가지 않으면
    /// 검증 기계에서 다른 것을 가리킬 수 있다. 어느 쪽도 안전하지 않아 거부한다.
    Symlink(PathBuf),
    /// 파일 이름이 UTF-8 이 아니다. 매니페스트는 텍스트이고 서명은 바이트열을
    /// 덮으므로, 표현할 수 없는 이름을 조용히 넘기면 그 파일이 서명 밖에 남는다.
    NonUtf8(PathBuf),
}

impl TreeError {
    /// 두 말 — 화면에는 [`fmt::Display`] 가 지금 언어로 고른다.
    pub(crate) fn text(&self) -> Text {
        match self {
            TreeError::Io { path, source } => Text::new(
                format!("{} 를 읽지 못했습니다: {source}", path.display()),
                format!("could not read {}: {source}", path.display()),
            ),
            TreeError::Symlink(p) => Text::new(
                format!(
                    "{} 는 심볼릭 링크입니다 — 플러그인 트리에 담을 수 없습니다",
                    p.display()
                ),
                format!(
                    "{} is a symbolic link — a rule folder cannot contain one",
                    p.display()
                ),
            ),
            TreeError::NonUtf8(p) => Text::new(
                format!("{} 의 이름이 UTF-8 이 아닙니다", p.display()),
                format!("the name of {} is not UTF-8", p.display()),
            ),
        }
    }
}

impl fmt::Display for TreeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text().get(remedy_sdk::i18n::current()))
    }
}

impl std::error::Error for TreeError {}

/// 디렉터리를 훑어 `경로 → sha256(hex)` 를 만든다.
///
/// - 경로는 `dir` 기준 상대경로, 구분자는 `/`
/// - `MANIFEST` 와 `MANIFEST.minisig` 는 **뺀다.** 목록이 자기 자신을 담을 수
///   없고, 서명 파일은 서명 대상이 아니다
/// - **숨김 파일도 담는다.** 빼면 그 이름을 골라 서명 밖에 파일을 둘 수 있다
/// - 빈 디렉터리는 담기지 않는다 — 파일 목록이기 때문이다. 플러그인이 빈
///   디렉터리에 의미를 두지 않으므로 이것으로 충분하다
pub fn collect(dir: &Path) -> Result<BTreeMap<String, String>, TreeError> {
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut |rel, path| {
        out.insert(rel, crate::sha256_hex(&read(path)?));
        Ok(())
    })?;
    Ok(out)
}

/// 파일 하나를 읽는다 — 못 읽으면 그 자리를 담은 오류다.
fn read(path: &Path) -> Result<Vec<u8>, TreeError> {
    std::fs::read(path).map_err(|e| TreeError::Io {
        path: path.to_path_buf(),
        source: e,
    })
}

/// 폴더의 파일마다 `visit(상대 경로, 실제 경로)` 를 부른다 — [`collect`] 와 [`SignedDir::open`] 이 같은 규칙으로
/// 걷는다(심볼릭 링크 · UTF-8 이 아닌 이름은 거부 · `MANIFEST` 와 그 서명 파일은 뺀다 · 숨김 파일도 담는다).
fn walk(
    root: &Path,
    cur: &Path,
    visit: &mut dyn FnMut(String, &Path) -> Result<(), TreeError>,
) -> Result<(), TreeError> {
    let entries = std::fs::read_dir(cur).map_err(|e| TreeError::Io {
        path: cur.to_path_buf(),
        source: e,
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| TreeError::Io {
            path: cur.to_path_buf(),
            source: e,
        })?;
        let path = entry.path();

        // `symlink_metadata` 를 쓴다 — `metadata` 는 링크를 따라가므로 링크인지
        // 알 수 없다.
        let meta = std::fs::symlink_metadata(&path).map_err(|e| TreeError::Io {
            path: path.clone(),
            source: e,
        })?;
        if meta.file_type().is_symlink() {
            return Err(TreeError::Symlink(path));
        }

        if meta.is_dir() {
            walk(root, &path, visit)?;
            continue;
        }

        let rel = path.strip_prefix(root).unwrap_or(&path);
        let Some(rel) = rel.to_str() else {
            return Err(TreeError::NonUtf8(path));
        };
        let rel = rel.replace('\\', "/");
        if rel == MANIFEST_NAME || rel == SIGNATURE_NAME {
            continue;
        }

        visit(rel, &path)?;
    }
    Ok(())
}

/// 서명을 확인한 폴더 — **확인할 때 읽은 그 바이트**를 들고 있다.
///
/// 이 값이 있다는 것이 곧 서명 · 파일 목록 대조가 통과했다는 뜻이다([`crate::Verified`] 와 같은 규칙). 담는 것은
/// 서명 목록의 파일뿐이고, 그 바이트는 해시를 낸 바로 그 버퍼다 — 부르는 쪽은 디스크를 다시 읽지 않고 이것을 쓴다.
#[derive(Debug, Clone)]
pub struct SignedDir {
    comment: TrustedComment,
    files: BTreeMap<String, Vec<u8>>,
    /// [`SignedDir::manifest_sha256`].
    manifest_sha256: String,
    /// [`SignedDir::key_id`].
    key_id: Option<String>,
}

/// [`SignedDir::open`] 이 폴더를 받지 않은 까닭. **없는 것과 틀린 것을 나눈다** — 서명 없는 폴더를 "검증 실패" 와
/// 뭉뚱그리면 받는 사람이 원인을 찾는 데 시간을 쓴다.
#[derive(Debug)]
pub enum OpenError {
    /// `MANIFEST` 나 그 서명 파일을 읽지 못했다 — 서명되지 않은 폴더다.
    Unsigned {
        path: PathBuf,
        source: std::io::Error,
    },
    /// 서명이 맞지 않거나 파일 목록이 어긋난다(바뀐 · 빠진 · 목록 밖 파일).
    Invalid(TrustError),
    /// 폴더를 걷기 규칙대로 읽지 못했다(심볼릭 링크 · UTF-8 이 아닌 이름 · 읽기 실패).
    Walk(TreeError),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::Unsigned { path, source } => write!(
                f,
                "{}: {} ({source})",
                path.display(),
                remedy_sdk::i18n::t("서명되지 않은 폴더입니다", "the folder is not signed")
            ),
            OpenError::Invalid(e) => write!(f, "{e}"),
            OpenError::Walk(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for OpenError {}

impl SignedDir {
    /// 앵커로 폴더의 서명을 확인하고, 서명 목록의 파일을 읽은 그 바이트와 함께 돌려준다.
    ///
    /// 차례: `MANIFEST` · 서명 파일 → 서명 확인([`crate::verify_manifest`]) → 폴더 걷기([`collect`] 와 같은 규칙).
    /// 걸으며 **목록에 있는 파일은 한 번 읽고** 그 버퍼로 해시를 내어 보관한다. **목록에 없는 파일은 읽지 않는다** —
    /// 있다는 것만으로 목록 밖 파일이다. 대조는 [`crate::Verified::check_tree`] 그대로다.
    pub fn open(anchor: &Anchor, dir: &Path) -> Result<Self, OpenError> {
        let manifest_path = dir.join(MANIFEST_NAME);
        let manifest = std::fs::read(&manifest_path).map_err(|e| OpenError::Unsigned {
            path: manifest_path,
            source: e,
        })?;
        let sig_path = dir.join(SIGNATURE_NAME);
        let signature = std::fs::read_to_string(&sig_path).map_err(|e| OpenError::Unsigned {
            path: sig_path,
            source: e,
        })?;
        let verified =
            crate::verify_manifest(anchor, &manifest, &signature).map_err(OpenError::Invalid)?;

        let mut hashes = BTreeMap::new();
        let mut files = BTreeMap::new();
        walk(dir, dir, &mut |rel, path| {
            if verified.manifest().contains(&rel) {
                let bytes = read(path)?;
                hashes.insert(rel.clone(), crate::sha256_hex(&bytes));
                files.insert(rel, bytes);
            } else {
                // 해시 칸은 비워 둔다 — 대조는 목록에 없다는 것만 본다(`TreeDiff::Extra`).
                hashes.insert(rel, String::new());
            }
            Ok(())
        })
        .map_err(OpenError::Walk)?;
        verified.check_tree(&hashes).map_err(OpenError::Invalid)?;

        Ok(Self {
            comment: verified.comment().clone(),
            files,
            manifest_sha256: crate::sha256_hex(&manifest),
            key_id: anchor.key_id().map(str::to_string),
        })
    }

    /// 서명 안에 들어 있던 주석.
    pub fn comment(&self) -> &TrustedComment {
        &self.comment
    }

    /// **서명을 확인한** `MANIFEST` 바이트의 sha256(소문자 hex) — 그 목록이 덮는 폴더 전체의 신원이다. 디스크를 다시
    /// 읽지 않고 확인한 그 버퍼로 낸 값이라, 같은 폴더를 `sha256sum <폴더>/MANIFEST` 로 재면 같은 값이 나온다.
    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }

    /// 서명을 확인한 앵커의 minisign key id([`crate::Anchor::key_id`]).
    pub fn key_id(&self) -> Option<&str> {
        self.key_id.as_deref()
    }

    /// 폴더 기준 상대 경로(구분자 `/`)의 파일 — 서명 목록에 없으면 `None`.
    pub fn file(&self, rel: &str) -> Option<&[u8]> {
        self.files.get(rel).map(Vec::as_slice)
    }

    /// 서명 목록의 파일 전부 — 상대 경로의 이름순.
    pub fn files(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.files
    }
}
