//! 경로·문자열 정규화 (설계-02 §4 "경로 비교 규칙").
//!
//! **경로 비교는 오탐·미탐의 최대 원인이다.** 그래서 규칙을 스키마 수준에서
//! 고정하고, 수집기와 평가기가 같은 코드를 쓴다. 두 곳에 각자 구현하면 언젠가
//! 미세하게 갈라지고, 그 차이는 "왜 이 환경에서만 안 잡히는가" 로 나타난다.
//!
//! `remedy-detect` 는 `remedy-platform` 에 의존할 수 없으므로(설계-04 §1) 이
//! 규칙이 SDK 에 있어야 양쪽이 공유할 수 있다.

use crate::catalog::Platform;
use std::borrow::Cow;
use unicode_normalization::UnicodeNormalization;

/// 비교 전에 항상 거치는 유니코드 정규화.
///
/// 한글은 조합형(NFD)과 완성형(NFC)의 바이트열이 완전히 다르다. 외부 매체나
/// 타 OS 를 거친 파일명이 NFD 로 들어오는 경우가 실제로 있고, 정규화하지 않으면
/// **같은 이름의 폴더가 다른 문자열로 보인다.**
pub fn nfc(s: &str) -> String {
    s.nfc().collect()
}

/// 로케일에 의존하지 않는 소문자 변환.
///
/// 로케일 의존 변환은 터키어 로케일에서 `I`/`ı` 가 어긋나는 등 재현 불가능한
/// 차이를 만든다. 한글에는 대소문자가 없지만 경로에 섞인 ASCII 가 같은 함정을 밟는다.
pub fn fold_case(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii() {
                c.to_ascii_lowercase()
            } else {
                c
            }
        })
        .collect()
}

/// 저장용 경로 정규화. **대소문자를 접지 않는다.**
///
/// 레코드에 담기는 경로는 사람이 보고 계획이 지목하는 값이다. 소문자로 접어
/// 저장하면 `plan.json` 이 사용자가 Task Scheduler 나 탐색기에서 보는 것과 다른
/// 경로를 보여 주고, 감사 로그의 값이 실제 대상과 달라진다. **접는 것은 비교의
/// 몫이지 저장의 몫이 아니다.**
///
/// Windows: `/` → `\` · `\\?\` 접두 제거 · 후행 구분자 제거
/// Linux:   후행 구분자 제거
///
/// **심볼릭 링크·정션은 해석하지 않는다.** 비교 대상은 표기된 경로다. 링크를
/// 따라가면 재귀 삭제가 링크된 디렉터리로 번질 수 있다.
///
/// 환경변수 전개와 8.3 단축 이름 해석은 여기서 하지 않는다 — 실제 시스템 접근이
/// 필요하고, 이 크레이트는 시스템에 닿지 않는다. 수집기가 전개된 경로를 담는다.
pub fn for_record(p: &str, platform: Platform) -> String {
    let mut s = nfc(p);

    if platform == Platform::Windows {
        s = s.replace('/', "\\");
        // \\?\C:\x -> C:\x  /  \\?\UNC\server\share -> \\server\share
        if let Some(rest) = s.strip_prefix("\\\\?\\") {
            s = match rest.strip_prefix("UNC\\") {
                Some(unc) => format!("\\\\{unc}"),
                None => rest.to_string(),
            };
        }
    }

    trim_trailing_separators(&s, platform)
}

/// 비교용 경로 정규화. 비교의 좌우 양쪽에 같은 함수를 적용해야 의미가 있다.
///
/// `for_record` 에 더해 **Windows 에서 대소문자를 접는다.** 그러지 않으면
/// `NODE.EXE` 와 `node.exe` 가 다른 것이 되어 조용한 미탐을 만든다.
pub fn for_compare(p: &str, platform: Platform) -> String {
    let s = for_record(p, platform);
    if platform == Platform::Windows {
        fold_case(&s)
    } else {
        s
    }
}

/// **경계 비교 전용** 정규화 — 보호 목록과 견줄 때만 쓴다.
///
/// # 왜 [`for_compare`] 로는 모자라는가
///
/// `for_compare` 는 **저장되는 글자**를 다듬는다(구분자 통일 · 끝 구분자 제거 · Windows 대소문자). 그래서 같은 자리를
/// 가리키는 다른 표기가 다른 글자로 남는다 — 겹친 구분자, `.` · `..` 성분, Windows 이름 끝의 점이 그렇다. 보호 판정이
/// 그 글자를 그대로 접두 비교하면 **운영체제가 여는 자리와 우리가 견준 자리가 갈린다.** 이 함수는 표기를 운영체제가 푸는
/// 대로 접는다.
///
/// # 막는 방향에만 쓴다
///
/// 접은 값으로 "안이다 → 허용한다" 를 정하지 않는다. 읽기 상한([`is_within`])은 글자 그대로 견주므로, 상한 아래에서 시작해
/// 되짚는 표기를 **안으로** 읽는다 — 그래서 쓰고 지우는 쪽은 그런 대상을 견주기 앞에서 거절한다([`resolves_elsewhere`]).
/// 저장 · 표시에도 쓰지 않는다([`for_record`]).
///
/// # Windows 의 규칙 (`GetFullPathNameW` 로 잰 것 · 2026-12-29)
///
/// - 가운데 성분은 끝의 점 **하나만** 떨어지고, 그 앞도 점이면 그대로다. 끝의 빈칸은 **남는다** — `C:\Windows \x` 는
///   `C:\Windows\x` 가 아니라 따로 있는 폴더다(악성코드가 실제로 만든다). 접으면 그 안의 파일을 보호 대상으로 읽어
///   치료하지 못한다.
/// - 마지막 성분은 끝의 점 · 빈칸이 모두 떨어진다.
/// - `<이름>:<스트림>` 은 그 이름의 자리로 본다 — 폴더에 붙는 스트림 표기는 그 폴더 자체를 연다.
///
/// **디스크를 읽지 않는다.** 링크처럼 그 기계의 파일 시스템을 물어야 아는 별칭은 풀지 못한다(설계-02 §4 — *"링크를
/// 해석하지 않는다"*).
pub fn boundary_key(path: &str, platform: Platform) -> String {
    if platform != Platform::Windows {
        let s = nfc(path);
        let root = if s.starts_with('/') { "/" } else { "" };
        let parts = resolve_dots(s.split('/'), root.is_empty(), 0);
        return format!("{root}{}", parts.join("/"));
    }
    let s = fold_case(&nfc(path).replace('/', "\\"));
    let s = match s.strip_prefix("\\\\?\\") {
        Some(rest) => match rest.strip_prefix("unc\\") {
            Some(unc) => format!("\\\\{unc}"),
            None => rest.to_string(),
        },
        None => s,
    };
    // 뿌리와 그 아래를 가른다. `floor` 는 `..` 로도 넘어설 수 없는 성분 수다 — UNC 는 `\\서버\공유` 둘이 뿌리다.
    let (root, rest, floor) = if let Some(unc) = s.strip_prefix("\\\\") {
        ("\\\\".to_string(), unc, 2)
    } else if s.as_bytes().get(1) == Some(&b':') {
        let (drive, rest) = s.split_at(2);
        // `C:` 는 [`for_compare`] 와 같이 그 드라이브의 뿌리로 읽는다. `C:x` 는 지금 폴더 기준이라 뿌리를 붙이지 않는다.
        if rest.is_empty() || rest.starts_with('\\') {
            (format!("{drive}\\"), rest, 0)
        } else {
            (drive.to_string(), rest, 0)
        }
    } else if s.starts_with('\\') {
        ("\\".to_string(), s.as_str(), 0)
    } else {
        (String::new(), s.as_str(), 0)
    };
    let names: Vec<&str> = rest.split('\\').filter(|p| !p.is_empty()).collect();
    let last = names.len().saturating_sub(1);
    let opened = names
        .iter()
        .enumerate()
        .map(|(i, p)| win32_component(p, i == last))
        // 스트림 표기는 그 이름의 자리다.
        .map(|p| p.split(':').next().unwrap_or(p));
    let parts = resolve_dots(opened, root.is_empty(), floor);
    format!("{root}{}", parts.join("\\"))
}

/// `.` 과 빈 성분을 버리고 `..` 을 푼다. 뿌리(와 `floor` 개의 성분) 위로는 올라가지 않는다 — 상대 경로일 때만 되짚기가
/// 글자로 남는다.
fn resolve_dots<'a>(
    names: impl Iterator<Item = &'a str>,
    relative: bool,
    floor: usize,
) -> Vec<&'a str> {
    let mut out: Vec<&str> = Vec::new();
    for name in names {
        match name {
            "" | "." => {}
            ".." if out.len() > floor && out.last() != Some(&"..") => {
                out.pop();
            }
            ".." if relative => out.push(name),
            ".." => {}
            _ => out.push(name),
        }
    }
    out
}

/// Win32 가 성분 하나를 여는 이름 — 규칙은 [`boundary_key`] 에 있다. `.` · `..` 은 그대로 돌려준다.
fn win32_component(name: &str, last: bool) -> &str {
    if name == "." || name == ".." {
        return name;
    }
    if last {
        return name.trim_end_matches(['.', ' ']);
    }
    match name.strip_suffix('.') {
        Some(cut) if !cut.is_empty() && !cut.ends_with('.') => cut,
        _ => name,
    }
}

/// 이 표기를 운영체제가 **적힌 글자와 다른 자리로 푸는가** — 그러면 쓰기 · 삭제 대상으로 받지 않는다.
///
/// [`boundary_key`] 가 접어 주는 꼴도 받지 않는다. 접는 것은 판정을 맞추고, 받지 않는 것은 판정한 글자와 여는 글자 사이에
/// 틈이 남지 않게 한다. 파일 시스템 경로만 묻는다 — 레지스트리 값 이름과 작업 등록 경로에는 이 규칙이 없다.
///
/// - 어디서나: `.` · `..` 성분
/// - Windows: 이름 끝이 떨어지는 성분([`win32_component`]) · 점과 빈칸만으로 된 성분 · 가운데 성분의 `:` 과 끝 성분의
///   `$INDEX_ALLOCATION`(폴더의 스트림 표기) · 드라이브나 공유로 시작하지 않는 장치 경로 · 드라이브 글자 뒤가 비지 않은
///   상대 경로(`C:x`)
///
/// **겹친 구분자는 여기서 받는다** — 운영체제도 [`boundary_key`] 도 하나로 읽어 갈리지 않고, 끝이 구분자인 환경 변수 ·
/// 홈이 `/` 인 계정에서 우리가 편 경로도 그 꼴이다. 보호 대상을 가리키면 그때 막는다([`doubled_separator`]).
pub fn resolves_elsewhere(path: &str, platform: Platform) -> bool {
    if platform != Platform::Windows {
        return path.split('/').any(|p| p == "." || p == "..");
    }
    let s = fold_case(&path.replace('/', "\\"));
    let rest = match s.strip_prefix("\\\\?\\") {
        // `\\?\C:\` 와 `\\?\UNC\` 만 보통 경로와 같은 자리다. 볼륨 번호 · 장치 이름은 견줄 수 없다.
        Some(r) => match r.strip_prefix("unc\\") {
            Some(unc) => unc,
            None if starts_with_drive(r) => &r[2..],
            None => return true,
        },
        None if s.starts_with("\\\\.\\") || s.starts_with("\\??\\") || s.starts_with("\\\\\\") => {
            return true
        }
        None => match s.strip_prefix("\\\\") {
            Some(unc) => unc,
            None if s.as_bytes().get(1) == Some(&b':') => {
                let r = &s[2..];
                if !r.is_empty() && !r.starts_with('\\') {
                    return true;
                }
                r
            }
            None => s.as_str(),
        },
    };
    let names: Vec<&str> = rest.split('\\').filter(|p| !p.is_empty()).collect();
    let last = names.len().saturating_sub(1);
    names.iter().enumerate().any(|(i, p)| {
        (p.contains('.') && p.chars().all(|c| c == '.' || c == ' '))
            || win32_component(p, i == last) != *p
            || (i != last && p.contains(':'))
            || p.contains(":$index_allocation")
    })
}

/// 드라이브 글자와 뿌리로 시작하는가(`c:\`).
fn starts_with_drive(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

/// 구분자가 겹쳐 있는가. Windows 의 UNC 머리(`\\서버`)와 `\\?\` 는 세지 않는다.
pub fn doubled_separator(path: &str, platform: Platform) -> bool {
    if platform != Platform::Windows {
        return path.contains("//");
    }
    let s = path.replace('/', "\\");
    s.strip_prefix("\\\\").unwrap_or(&s).contains("\\\\")
}

fn trim_trailing_separators(s: &str, platform: Platform) -> String {
    let sep = if platform == Platform::Windows {
        '\\'
    } else {
        '/'
    };
    // 루트 자체(`C:\`, `/`)는 남긴다. 전부 깎으면 `C:` 가 되어 의미가 달라진다.
    let trimmed = s.trim_end_matches(sep);
    if trimmed.is_empty() || trimmed.ends_with(':') {
        let mut out = trimmed.to_string();
        out.push(sep);
        out
    } else {
        trimmed.to_string()
    }
}

/// 룰이 적은 리터럴 값의 정규화.
///
/// 경로가 아닌 값(명령줄 조각 등)도 NFC 로 맞춘다. **룰 작성자의 편집기가 무엇을
/// 뱉었는지에 판정이 좌우되면 안 된다.**
pub fn literal(s: &str) -> String {
    nfc(s)
}

/// `<폴더>/<이름 꼴>` 로 나눈다. 와일드카드가 폴더 쪽에 있으면 `None` — 한 폴더 안만
/// 고르므로 담는 범위가 선언에서 바로 읽힌다.
///
/// `collect_extra` 의 글롭과 `scan_roots` 의 글롭 뿌리(코어 1.2.0)가 이 규칙 하나를
/// 쓴다. 이름 쪽에 와일드카드가 없어도 나눈다 — 글롭인지는 [`glob_root`] 가 가린다.
pub fn split_glob(pattern: &str) -> Option<(&str, &str)> {
    let cut = pattern.rfind(['/', '\\'])?;
    let (dir, name) = (&pattern[..cut], &pattern[cut + 1..]);
    if dir.is_empty() || name.is_empty() || dir.contains(['*', '?']) {
        return None;
    }
    Some((dir, name))
}

/// 파일 시스템 뿌리가 **글롭 뿌리**인가 — 마지막 칸에만 `*` · `?` 가 있다.
///
/// 글롭 뿌리는 그 폴더 **바로 아래**에서 이름이 맞는 파일만 고른다. 하위 폴더로
/// 내려가지 않고, **폴더 자체는 고르지 않는다.** 그래서 상한으로 읽으면 "그 폴더의
/// 이 꼴 파일들" 이고, 그 폴더를 겨눈 재귀 삭제는 상한 밖이다 — `TEMP` 를 보되
/// `TEMP` 를 지울 수는 없게 하는 것이 이 꼴이 생긴 까닭이다(2026-11-08 · EvilAI 의
/// 보도 꼴은 페이로드를 `TEMP` 바로 아래에 둔다).
///
/// **레지스트리 뿌리는 아니다.** 그쪽의 끝 `\*` 는 "직속 하위 키로 펼친다" 는 다른
/// 문법이다(린트 `check_overbroad`).
pub fn glob_root(root: &str) -> Option<(&str, &str)> {
    if crate::catalog::is_registry_root(root) {
        return None;
    }
    let (dir, name) = split_glob(root)?;
    name.contains(['*', '?']).then_some((dir, name))
}

/// 글롭 뿌리의 폴더 칸을 **열거나 있는지 물을 자리**로 바꾼다 — Windows 에서 폴더 칸이 드라이브 뿌리(`E:\*.lnk` 를
/// 나눈 `E:`)이면 `E:\` 다. 다른 꼴과 리눅스는 그대로다.
///
/// Windows 에서 `E:` 는 그 드라이브의 **지금 폴더**다. 걷는 쪽(`remedy-platform` 의 글롭 걷기)과 있는지 묻는 쪽
/// (`remedy-collect` 의 뿌리 묻기)이 이것 하나를 지나 같은 자리를 본다 — 걷기만 `E:\` 로 바꿨던 동안에는 묻는 쪽이
/// 지금 폴더를 물어, 그 폴더가 없으면 멀쩡한 뿌리를 없는 뿌리로 세어 걷지 않고 잠겼으면 읽지 못한 자리로 셌다.
pub fn glob_dir_to_open(dir: &str, platform: Platform) -> Cow<'_, str> {
    if platform == Platform::Windows && dir.ends_with(':') {
        Cow::Owned(format!("{dir}\\"))
    } else {
        Cow::Borrowed(dir)
    }
}

/// 잎 이름이 꼴 가운데 하나에 맞는가 — **대소문자를 가리지 않는다**(코어 1.11.0 · `file_names` ·
/// `archive_members`).
///
/// 플랫폼대로 접는 [`for_compare`] 와 다르다. 이 꼴들은 배포물의 이름을 겨누고, 배포물은 플랫폼과 무관하게
/// `APP.JAR` · `Log4j-Core-2.14.1.Jar` 로 온다(옛 log4j 시험 묶음이 그 모양을 지킨다).
pub fn name_in(patterns: &[String], name: &str) -> bool {
    let n = fold_case(name);
    patterns
        .iter()
        .any(|p| name_matches(&n, &fold_case(p.trim())))
}

/// 경로의 잎 이름 — `\` 와 `/` 둘 다 구분자로 본다.
pub fn leaf_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// 이름 하나에 `*`(아무 길이) · `?`(한 글자)를 맞춘다. 되돌아가기는 마지막 별에서만
/// 하므로 이름 길이 × 꼴 길이를 넘지 않는다 — 정규식처럼 터지지 않는다.
///
/// 대소문자는 접지 않는다 — 부르는 쪽이 [`for_compare`] 를 거친 두 값을 준다.
pub fn name_matches(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || (p[pi] != '*' && p[pi] == t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi + 1, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

/// `haystack` 이 `needle` 을 경로 성분 경계에서 포함하는가.
///
/// 단순 부분 문자열 비교는 `C:\Program Files\Foo` 와 `C:\Program Files\Foobar` 를
/// 구분하지 못한다. 재귀 삭제의 상한 판정에서 그 차이는 치명적이다.
///
/// `parent` 가 [`glob_root`] 면 **그 폴더 바로 아래의 이름이 맞는 파일**만 안이다 —
/// 폴더 자체와 하위 폴더는 밖이다.
///
/// 폴더 칸이 드라이브 뿌리(`E:\*.lnk`)이면 정규화가 끝 구분자를 남기므로(`e:\`) 떼고 레코드의 부모(`e:`)와
/// 견준다 — 그대로 견주던 동안에는 그 뿌리 바로 아래의 어떤 파일도 안이 아니었다. 이름이 빈 것(뿌리 자체)은 밖이다.
pub fn is_within(child: &str, parent: &str, platform: Platform) -> bool {
    let sep = if platform == Platform::Windows {
        '\\'
    } else {
        '/'
    };
    if let Some((dir, pattern)) = glob_root(parent) {
        let c = for_compare(child, platform);
        let d = for_compare(dir, platform);
        let d = d.strip_suffix(sep).unwrap_or(&d);
        let p = for_compare(pattern, platform);
        return c.rfind(sep).is_some_and(|cut| {
            let name = &c[cut + 1..];
            &c[..cut] == d && !name.is_empty() && name_matches(name, &p)
        });
    }
    let c = for_compare(child, platform);
    let p = for_compare(parent, platform);
    if c == p {
        return true;
    }
    let prefix = if p.ends_with(sep) {
        p
    } else {
        format!("{p}{sep}")
    };
    c.starts_with(&prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 완성형 문자열을 조합형으로 풀어 놓는다. 테스트 전제를 만들기 위한 것이다.
    fn to_nfd(s: &str) -> String {
        s.nfd().collect()
    }

    #[test]
    fn nfc_makes_decomposed_hangul_equal() {
        // 조합형으로 들어온 '한글' 과 완성형 '한글' 은 바이트열이 다르다.
        let composed = "한글";
        let decomposed = to_nfd(composed);
        assert_ne!(composed, decomposed.as_str(), "전제: 두 표기는 다르다");
        assert_eq!(nfc(&decomposed), composed, "정규화하면 같아져야 한다");
    }

    #[test]
    fn windows_paths_fold_case_and_separators() {
        let a = for_compare("C:/Users/Test/AppData/", Platform::Windows);
        let b = for_compare("c:\\users\\test\\appdata", Platform::Windows);
        assert_eq!(a, b);
    }

    #[test]
    fn windows_strips_extended_prefix() {
        assert_eq!(
            for_compare("\\\\?\\C:\\x\\y", Platform::Windows),
            for_compare("C:\\x\\y", Platform::Windows)
        );
        assert_eq!(
            for_compare("\\\\?\\UNC\\srv\\share\\f", Platform::Windows),
            for_compare("\\\\srv\\share\\f", Platform::Windows)
        );
    }

    #[test]
    fn root_keeps_its_separator() {
        assert_eq!(for_compare("C:\\", Platform::Windows), "c:\\");
        assert_eq!(for_compare("/", Platform::Linux), "/");
    }

    #[test]
    fn linux_is_case_sensitive() {
        assert_ne!(
            for_compare("/home/Test", Platform::Linux),
            for_compare("/home/test", Platform::Linux)
        );
    }

    #[test]
    fn within_respects_component_boundary() {
        let p = Platform::Windows;
        assert!(is_within("C:\\a\\b\\c.txt", "C:\\a\\b", p));
        assert!(
            is_within("C:\\a\\b", "C:\\a\\b", p),
            "자기 자신은 안에 있다"
        );
        assert!(
            !is_within("C:\\a\\bcd", "C:\\a\\b", p),
            "'b' 와 'bcd' 를 구분하지 못하면 재귀 삭제의 상한이 무너진다"
        );
        assert!(is_within("C:\\A\\B\\x", "c:\\a\\b", p), "대소문자 무시");
    }

    #[test]
    fn within_handles_decomposed_hangul() {
        let p = Platform::Windows;
        let parent = "C:\\사용자";
        let child_nfd = to_nfd("C:\\사용자\\문서");
        assert!(
            is_within(&child_nfd, parent, p),
            "NFD 로 들어온 한글 경로도 같은 트리로 인식되어야 한다"
        );
    }

    #[test]
    fn glob_root_is_a_last_segment_pattern_on_a_file_path_only() {
        let t = r"C:\Users\a\AppData\Local\Temp\*.js";
        assert_eq!(
            glob_root(t),
            Some((r"C:\Users\a\AppData\Local\Temp", "*.js"))
        );
        assert_eq!(glob_root("/tmp/*.s?"), Some(("/tmp", "*.s?")));
        assert_eq!(
            glob_root(r"C:\x\a.js"),
            None,
            "와일드카드가 없으면 글롭이 아니다"
        );
        assert_eq!(
            glob_root(r"C:\x\*\a.js"),
            None,
            "폴더 칸의 와일드카드는 받지 않는다"
        );
        assert_eq!(
            glob_root(r"HKLM\SOFTWARE\Microsoft\x\*"),
            None,
            "레지스트리의 끝 `\\*` 는 하위 키 펼치기다"
        );
    }

    /// 글롭 뿌리는 그 폴더 바로 아래의 맞는 파일만 고른다 — **폴더 자체는 밖이다.**
    /// 그래서 상한으로 쓰면 `TEMP` 의 `.js` 는 지울 수 있어도 `TEMP` 는 못 지운다.
    #[test]
    fn a_glob_root_holds_the_matching_files_but_not_the_folder() {
        let w = Platform::Windows;
        let root = r"C:\Users\a\AppData\Local\Temp\*.js";
        assert!(is_within(
            r"C:\Users\a\AppData\Local\Temp\0b3cor.js",
            root,
            w
        ));
        assert!(
            is_within(r"C:\USERS\A\APPDATA\LOCAL\TEMP\0B3COR.JS", root, w),
            "Windows 는 대소문자를 접는다 — 보도는 TEMP 로 적는다"
        );
        assert!(!is_within(r"C:\Users\a\AppData\Local\Temp", root, w));
        assert!(!is_within(r"C:\Users\a\AppData\Local\Temp\x\a.js", root, w));
        assert!(!is_within(r"C:\Users\a\AppData\Local\Temp\a.txt", root, w));
        assert!(!is_within(r"C:\Users\a\AppData\Local\Temp2\a.js", root, w));

        let l = Platform::Linux;
        assert!(is_within("/tmp/a.sh", "/tmp/*.sh", l));
        assert!(!is_within("/tmp", "/tmp/*.sh", l));
        assert!(!is_within("/tmp/x/a.sh", "/tmp/*.sh", l));
        assert!(
            !is_within("/tmp/A.SH", "/tmp/*.sh", l),
            "Linux 는 접지 않는다"
        );
    }

    /// **폴더 칸이 드라이브 뿌리인 글롭 뿌리**(`E:\*.lnk` — `%REMOVABLE%\*.lnk` 도 이 꼴로 펴진다)도 그 바로 아래의
    /// 맞는 파일을 안으로 본다. 정규화가 뿌리에만 끝 구분자를 남기므로(`e:\`) 레코드의 부모(`e:`)와 그대로 견주면
    /// 아무것도 안이 아니었다. 뿌리 자체 · 하위 폴더 · 다른 이름은 여전히 밖이다.
    #[test]
    fn a_glob_root_on_a_drive_root_holds_the_files_right_under_it() {
        let w = Platform::Windows;
        let root = r"E:\*.lnk";
        assert!(is_within(r"E:\x.lnk", root, w));
        assert!(
            is_within(r"e:\X.LNK", root, w),
            "Windows 는 대소문자를 접는다"
        );
        assert!(!is_within(r"E:\sub\x.lnk", root, w));
        assert!(!is_within(r"E:\x.txt", root, w));
        assert!(!is_within(r"F:\x.lnk", root, w));
        // 이름 칸이 별표뿐인 꼴도 **뿌리 자체는 밖이다** — 드라이브를 통째로 겨눈 삭제가 상한을 지나면 안 된다.
        for itself in [r"E:\", "E:"] {
            assert!(!is_within(itself, r"E:\*", w), "{itself}");
        }
    }

    /// 걷기와 묻기가 함께 쓰는 열 자리 — Windows 의 드라이브 뿌리 폴더 칸(`E:`)만 `E:\` 가 되고, 다른 꼴과 리눅스는
    /// 그대로다.
    #[test]
    fn a_drive_root_folder_part_opens_the_root_of_that_drive_on_windows_only() {
        let (w, l) = (Platform::Windows, Platform::Linux);
        assert_eq!(glob_dir_to_open("E:", w), r"E:\");
        assert_eq!(glob_dir_to_open("e:", w), r"e:\");
        for same in [r"E:\Temp", r"C:\Windows\Temp", "/tmp"] {
            assert_eq!(glob_dir_to_open(same, w), same, "{same}");
        }
        for same in ["E:", "/tmp", "/", "/opt/a:"] {
            assert_eq!(glob_dir_to_open(same, l), same, "{same}");
        }
    }

    /// 우리가 저장하는 표기(정규 표기)에서는 [`boundary_key`] 가 [`for_compare`] 와 같다 — 보호 판정을 그쪽으로 옮겨도
    /// 정상 경로의 판정은 그대로다.
    #[test]
    fn a_boundary_key_of_a_plain_path_is_what_for_compare_gives() {
        let w = Platform::Windows;
        for p in [
            r"C:\",
            "C:",
            r"C:\Windows\System32",
            r"C:\Windows\System32\",
            r"c:/Users/Alice/App Data/a..b.exe",
            r"\\srv\share\dir\f.txt",
            r"\\?\C:\x\y",
            r"\\?\UNC\srv\share\f",
            r"C:\Windows \System32\x.dll",
            r"C:\사용자\문서",
        ] {
            assert_eq!(boundary_key(p, w), for_compare(p, w), "{p}");
            assert!(!resolves_elsewhere(p, w), "{p}");
            assert!(!doubled_separator(p, w), "{p}");
        }
        let l = Platform::Linux;
        for p in [
            "/",
            "/etc",
            "/etc/",
            "/home/a/.../x",
            "/home/a/. /x",
            "/A/b",
        ] {
            assert_eq!(boundary_key(p, l), for_compare(p, l), "{p}");
            assert!(!resolves_elsewhere(p, l), "{p}");
            assert!(!doubled_separator(p, l), "{p}");
        }
    }

    /// Windows 의 풀이는 `GetFullPathNameW` 가 낸 답과 같다. 왼쪽이 적힌 표기, 오른쪽이 그 함수가 낸 자리다.
    #[test]
    fn windows_names_fold_the_way_win32_opens_them() {
        let w = Platform::Windows;
        for (written, opened) in [
            (r"C:\a.\b", r"C:\a\b"),
            (r"C:\a .\b", r"C:\a \b"),
            (r"C:\a\..\b", r"C:\b"),
            (r"C:\a\b.", r"C:\a\b"),
            (r"C:\a\b..", r"C:\a\b"),
            (r"C:\a\b ", r"C:\a\b"),
            (r"C:\a\b. ", r"C:\a\b"),
            (r"C:\a\b .", r"C:\a\b"),
            (r"C:\a\...", r"C:\a"),
            (r"C:\a\.. ", r"C:\a"),
            (r"\\srv\share\..\x", r"\\srv\share\x"),
            (r"\\srv\share\a\..\..\x", r"\\srv\share\x"),
        ] {
            assert_eq!(
                boundary_key(written, w),
                for_compare(opened, w),
                "{written}"
            );
            assert!(resolves_elsewhere(written, w), "{written}");
        }
        // 떨어지지 않는 것은 접지도 거부하지도 않는다 — 따로 있는 이름이다.
        for own in [
            r"C:\a..\b",
            r"C:\a...\b",
            r"C:\a \b",
            r"C:\a. \b",
            r"C:\a\ \b",
        ] {
            assert_eq!(boundary_key(own, w), for_compare(own, w), "{own}");
            assert!(!resolves_elsewhere(own, w), "{own}");
        }
        // 겹친 구분자는 하나로 읽는다 — 표기만으로 거부하지는 않는다.
        for doubled in [r"C:\a\\b", "C:/a//b", r"C:\\a\b"] {
            assert_eq!(boundary_key(doubled, w), r"c:\a\b", "{doubled}");
            assert!(doubled_separator(doubled, w), "{doubled}");
            assert!(!resolves_elsewhere(doubled, w), "{doubled}");
        }
    }

    /// 폴더의 스트림 표기는 그 폴더를 연다. 파일의 스트림(`file.delete_stream` 의 대상)은 그대로 받고 그 파일의 자리로
    /// 본다.
    #[test]
    fn a_stream_is_judged_by_the_place_it_hangs_on() {
        let w = Platform::Windows;
        for folder in [
            r"C:\a::$INDEX_ALLOCATION\b",
            r"C:\a:$I30:$INDEX_ALLOCATION\b",
            r"C:\a\b::$index_allocation",
        ] {
            assert_eq!(boundary_key(folder, w), r"c:\a\b", "{folder}");
            assert!(resolves_elsewhere(folder, w), "{folder}");
        }
        for file in [r"C:\a\b.exe:Zone.Identifier", r"C:\a\b.exe:s:$DATA"] {
            assert_eq!(boundary_key(file, w), r"c:\a\b.exe", "{file}");
            assert!(!resolves_elsewhere(file, w), "{file}");
        }
    }

    /// 견줄 수 없는 자리 — 장치 · 볼륨 번호 · 드라이브의 지금 폴더 — 는 받지 않는다.
    #[test]
    fn a_place_that_cannot_be_compared_is_not_accepted() {
        let w = Platform::Windows;
        for p in [
            r"\\.\C:\x",
            r"\??\C:\x",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\x",
            r"\\?\Volume{0}\x",
            r"\\\srv\share\x",
            r"C:x\y",
        ] {
            assert!(resolves_elsewhere(p, w), "{p}");
        }
    }

    #[test]
    fn linux_folds_dots_and_doubled_separators_only() {
        let l = Platform::Linux;
        for (written, opened, refused) in [
            ("/a/../b", "/b", true),
            ("/../../b", "/b", true),
            ("/a/./b", "/a/b", true),
            ("//a/b", "/a/b", false),
            ("/a//b", "/a/b", false),
        ] {
            assert_eq!(boundary_key(written, l), opened, "{written}");
            assert_eq!(resolves_elsewhere(written, l), refused, "{written}");
            assert_eq!(doubled_separator(written, l), written.contains("//"));
        }
        // 뿌리가 없는 경로의 되짚기는 글자로 남는다 — 보호 목록의 절대 경로와 같아지지 않는다.
        assert_eq!(boundary_key("../../etc", l), "../../etc");
    }
}
