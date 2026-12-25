//! 작업 뒤 — 결과에 맞는 다음 할 일 · 위협별 안내 · 메뉴로 돌아가기(2026-11-17 에 main.rs 에서 옮겼다).

use super::*;

/// 고객이 보는 사용법. 명령은 둘이면 된다 — 치료와 되돌리기.
/// 창이 곧바로 닫히지 않게 한 줄을 기다린다.
///
/// # 언제 기다리는가 — **인자가 없고 사람이 앞에 있을 때만**
///
/// 이 함수는 `main` 의 `None` 갈래에서만 불린다. 인자가 하나라도 있으면 여기
/// 오지 않는다 — 그것이 불변식이고 `never_waits.rs` 가 잠근다.
///
/// | 어떻게 불렀나 | stdin | 기다리는가 |
/// |---|---|---|
/// | 탐색기에서 더블클릭 | 새 콘솔 | **예** — 그러지 않으면 화면을 못 읽는다 |
/// | 콘솔에서 `remedy` | 그 콘솔 | 예 — 사람이 앞에 있다 |
/// | 스크립트·파이프·CI | 터미널 아님 | **아니오** — 무인 배포가 여기서 선다 |
/// | RunOnce 의 `verify …` | 무엇이든 | **아니오** — 인자가 있어 이 갈래를 지나지 않는다 |
///
/// # EOF 도 끝이다
///
/// `read_line` 이 0 을 돌려주면(stdin 이 닫혔다) 곧바로 반환한다. 기다리는 것은
/// **사람의 Enter 이지 입력 자체가 아니다.**
/// 이 작업이 시스템을 바꾸는가 — Ctrl+C 두 번으로 끊기면 부분(3), 아니면 "위협 없음"
/// 을 말할 수 없음(6)이다(`term`). 목록 반입도 상태 파일을 고쳐 쓰므로 바꾸는 쪽이다.
pub(super) fn changes_system(o: &guided::Outcome) -> bool {
    match o {
        guided::Outcome::RunWith(_) | guided::Outcome::TreatAll(..) => true,
        guided::Outcome::WithPlugin(w) => matches!(w, menu::WithPlugin::Run(_)),
        guided::Outcome::WithRun(r) => {
            matches!(r, menu::WithRun::Restore(_) | menu::WithRun::Resume(_))
        }
        guided::Outcome::WithFile(f, _) => matches!(
            f,
            menu::WithFile::Apply(_)
                | menu::WithFile::AllowImport(_)
                | menu::WithFile::RevokeImport(_)
        ),
        _ => false,
    }
}

/// 작업 뒤의 *다음 할 일* 을 가르는 갈래.
#[derive(Clone, Copy)]
pub(super) enum Flow {
    Scan,
    ScanAll,
    Treat,
    /// 찾은 것 모두 치료하기 — *다음 할 일* 은 [`treat_all`] 이 룰마다 지어 앞줄로 준다.
    TreatAll,
    Restore,
    Verify,
    /// 룰 서명 확인(`plugin verify --dir`) — 성공했을 때 끝줄을 풀이한다(`guidance`).
    Signature,
    /// 신고 묶음 — 만든 뒤 보낼 곳을 적는다(`guidance` · README "지원 · 신고" 와 같은 말).
    Report,
    Other,
}

/// 고른 룰이 치료하는가 — 검사만 뒤의 안내가 이것으로 갈린다. 다른 갈래는 치료하는 룰에서만
/// 메뉴에 서므로(`menu::items`) 참이다.
pub(super) fn treats_of(p: &guided::Outcome) -> bool {
    match p {
        guided::Outcome::WithPlugin(menu::WithPlugin::Scan(path)) => guided::treats(path),
        _ => true,
    }
}

pub(super) fn flow_of(p: &guided::Outcome) -> Flow {
    match p {
        guided::Outcome::WithPlugin(menu::WithPlugin::Scan(_)) => Flow::Scan,
        guided::Outcome::ScanAll(..) => Flow::ScanAll,
        guided::Outcome::TreatAll(..) => Flow::TreatAll,
        guided::Outcome::WithPlugin(menu::WithPlugin::Run(_))
        | guided::Outcome::RunWith(..)
        | guided::Outcome::WithFile(menu::WithFile::Apply(_), _) => Flow::Treat,
        guided::Outcome::WithRun(menu::WithRun::Restore(_)) => Flow::Restore,
        // **이어서 한 치료는 치료다** — 끝나면 유지 확인 · 복원 · 신고를 가리킨다(1.21.1 까지는 `Other` 라
        // 다음 할 일이 비었다 · 목표 remedy_시연전_안정화 흐름 표).
        guided::Outcome::WithRun(menu::WithRun::Resume(_)) => Flow::Treat,
        guided::Outcome::WithRun(menu::WithRun::Support(_)) => Flow::Report,
        guided::Outcome::WithPlugin(menu::WithPlugin::Verify(_)) => Flow::Verify,
        guided::Outcome::WithPlugin(menu::WithPlugin::VerifyBundle(_)) => Flow::Signature,
        _ => Flow::Other,
    }
}

/// 작업 뒤에 고를 만한 메뉴 줄 — 결과에 맞는 것만(목표 remedy_제품화 기준 6(d)).
/// 전에는 다음 할 일을 명령줄로만 적었다(`remedy restore --run …`).
///
/// `treats` 가 거짓이면(찾기만 하는 룰 · 모두 검사만에서 찾은 룰이 전부 그렇다) 치료를 권하지
/// 않는다 — 메뉴도 그 줄을 꺼 둔다(목표 remedy_출시_20261111 기준 4).
pub(super) fn next_steps(
    lang: remedy_sdk::i18n::Lang,
    flow: Flow,
    code: Code,
    treats: bool,
) -> Vec<(&'static str, menu::Line)> {
    match (flow, code) {
        (Flow::Scan | Flow::ScanAll, Code::FoundNotRemediated) if !treats => Vec::new(),
        // 모두 검사만 뒤의 줄은 메뉴 줄이 아니라 고르는 화면의 줄이라 따로 짓는다([`scan_all_block`]).
        (Flow::ScanAll, _) => Vec::new(),
        // 검사만 뒤에는 치료 하나만 권한다 — 접힌 운영자 명령(*승인한 계획을 수행하기*)으로
        // 보내면 승인한 적 없는 사람에게 '승인한 계획' 을 말하게 된다(v1.1.0 적대적 검토).
        (Flow::Scan, Code::FoundNotRemediated) => vec![(
            lang.t("찾은 것을 치료하려면", "To treat what was found"),
            menu::Line::Treat,
        )],
        // **유지 확인이 먼저다.** 되돌리기가 첫 줄이면 할 일 목록으로 읽혀 악성코드를 되살릴
        // 수 있다(같은 검토) — 되돌리기는 오탐일 때의 일이라 그 조건을 줄에 적는다.
        (Flow::Treat, Code::Remediated) => vec![
            (
                lang.t("치료가 유지되는지 보려면", "To check that it held"),
                menu::Line::Verify,
            ),
            (
                lang.t("오탐이라면", "If it was a false positive"),
                menu::Line::Undo,
            ),
            (
                lang.t("오탐을 신고하려면", "To report a false positive"),
                menu::Line::Report,
            ),
        ],
        (Flow::Treat | Flow::Verify, Code::FoundNotRemediated) => {
            vec![(lang.t("치료하려면", "To treat it"), menu::Line::Treat)]
        }
        // **되돌린 사람은 오탐이라고 본 사람이다** — 신고가 먼저고, 마음을 바꾼 사람의 다시 치료는 그다음이다.
        // 전에는 *치료하려면* 한 줄뿐이었다(목표 remedy_시연전_안정화 A7).
        (Flow::Restore, Code::NoThreat) => vec![
            (
                lang.t("오탐을 신고하려면", "To report a false positive"),
                menu::Line::Report,
            ),
            (
                lang.t("다시 치료하려면", "To treat it again"),
                menu::Line::Treat,
            ),
        ],
        // **이어서 하기가 아니다.** 실패한 Action 이 있어도 실행기는 모든 결과와 끝을 적으므로
        // 그 회차는 끝난 회차다 — 이어서 하기는 '이미 적용됨'(5)으로 거절한다(2026-11-07 적대적
        // 검토). 까닭을 해결한 뒤 새로 검사해 치료한다(README 결과 표 · 재시작 조언과 같은 말).
        //
        // **'남은 것을 치료' 라고 약속하지 않는다.** 판정의 근거가 이미 치워졌으면 다시 검사는
        // 위협 없음(0)으로 끝나고 실패한 항목은 그대로 남는다(rc.2 실측 — CWPdoor 바이너리는
        // 격리, 유닛 삭제만 읽기 전용으로 실패: 다시 검사 0 · 유닛 그대로).
        (Flow::Treat, Code::PartialFailure) => vec![
            (
                lang.t(
                    "까닭을 해결한 뒤 다시 검사하려면",
                    "To scan again once the cause is fixed",
                ),
                menu::Line::Treat,
            ),
            (lang.t("신고하려면", "To report it"), menu::Line::Report),
        ],
        // 복원은 이어서 할 회차를 만들지 않는다.
        (Flow::Restore, Code::PartialFailure) => {
            vec![(lang.t("신고하려면", "To report it"), menu::Line::Report)]
        }
        _ => Vec::new(),
    }
}

/// 메뉴 줄로 가리킬 수 없는 짧은 글 — 무엇을 보았는지 · 무엇을 했는지의 뜻.
///
/// **화면 밖으로 보내지 않는다**(목표 remedy_언어통일_콘솔안내 L6). 전에는 찾기만 하는 룰이 찾았을 때 · 치료가 끝났을 때 ·
/// 깨끗하게 끝났을 때 README 의 위협별 안내 주소와 받은 폴더의 `RELEASE.md` 경로를 적어 읽으러 보냈다. 이제 위협마다 할
/// 일은 룰이 `must_do` 칸으로 직접 말하고([`must_do_of`] — 찾은 항목 아래 · 다음 할 일 머리에), 여기는 결과의 뜻만 남긴다.
///
/// **깨끗하게 끝난 결과도 범위를 밝힌다**(2026-11-08 — 룰 대 공개 보도 대조). 룰은 공개 보도가 밝힌 꼴을 찾는다 —
/// *"위협이 발견되지 않았습니다"* 가 기계의 무죄로 읽히지 않게 한 줄을 더한다(종료 코드와 결과 줄은 그대로다).
///
/// **룰 서명 확인이 성공했을 때는 끝줄을 풀이한다** — 화면의 끝줄이 *"폐기 목록 없음 — 폐기 여부를 확인하지
/// 못했습니다"* 라 성공이 실패로 읽혔다(2026-11-08 적대적 검토 4바퀴).
pub(super) fn guidance(flow: Flow, code: Code, treats: bool) -> Option<String> {
    guidance_in(ui().lang, flow, code, treats)
}

/// [`guidance`] 의 몸 — 언어를 받는다. 시험 실행 파일의 `ui().lang` 은 늘 기본값(영어)이라, 언어를 받아야
/// 시험이 두 언어를 다 본다.
pub(super) fn guidance_in(
    lang: remedy_sdk::i18n::Lang,
    flow: Flow,
    code: Code,
    treats: bool,
) -> Option<String> {
    // **만든 묶음을 어디로 보내는지가 화면에 없었다**(1.21.1 · 목표 remedy_시연전_안정화 흐름 표) — 묶음에는
    // 경로 · 호스트명 · 사용자명이 그대로 들어 있어 공개 이슈에 붙이면 안 된다.
    if matches!((flow, code), (Flow::Report, Code::NoThreat)) {
        return Some(lang.t(SEND_TO.0, SEND_TO.1).to_string());
    }
    if matches!((flow, code), (Flow::Signature, Code::NoThreat)) {
        return Some(format!(
            "{}\n  {}",
            lang.t(SIGNED_OK.0, SIGNED_OK.1),
            lang.t(NO_REVOCATION_YET.0, NO_REVOCATION_YET.1)
        ));
    }
    let found_by_a_checker = matches!(
        (flow, code),
        (Flow::Scan | Flow::ScanAll, Code::FoundNotRemediated)
    ) && !treats;
    let clean = matches!(
        (flow, code),
        (
            Flow::Scan | Flow::ScanAll | Flow::Treat | Flow::TreatAll,
            Code::NoThreat
        )
    );
    if found_by_a_checker {
        Some(lang.t(CHECKER_FOUND.0, CHECKER_FOUND.1).to_string())
    } else if clean {
        Some(lang.t(CLEAN_SCOPE.0, CLEAN_SCOPE.1).to_string())
    } else {
        None
    }
}

/// 신고 묶음을 보낼 곳 — README "지원 · 신고" 와 같은 말. 줄마다 80칸 안이다.
pub(super) const SEND_TO: (&str, &str) = (
    "보낼 곳 — 이 도구를 나눠 준 담당자입니다.\n    \
     GitHub 에서 받았다면 security@estsecurity.com 으로 보내십시오.\n    \
     공개된 곳(이슈 등)에는 올리지 마십시오.",
    "Where to send it — whoever gave you this tool.\n    \
     If you got it from GitHub, send it to security@estsecurity.com.\n    \
     Do not post it anywhere public (issues included).",
);

pub(super) const CHECKER_FOUND: (&str, &str) = (
    "이 항목은 찾기만 합니다 — 바꾸지 않았습니다.",
    "This rule only detects — nothing was changed.",
);
pub(super) const CLEAN_SCOPE: (&str, &str) = (
    "'위협 없음' 은 이 항목이 아는 유형을 찾지 못했다는 뜻입니다.",
    "'No threat' means this item's known shapes were not found.",
);
pub(super) const SIGNED_OK: (&str, &str) = (
    "서명이 맞고, 룰 파일도 받은 그대로입니다.",
    "The signature matches and every rule file is as shipped.",
);
pub(super) const NO_REVOCATION_YET: (&str, &str) = (
    "'폐기 목록 없음' 은 아직 폐기한 룰이 없다는 뜻입니다.",
    "'no list' on the Revocation line means nothing has been revoked yet.",
);

/// 룰의 **꼭 할 일**(`must_do` · 코어 1.35.0) — 화면 언어의 줄, 그 언어가 없으면 영어. 룰을 읽지 못하거나 칸이 비면 비어
/// 있다 — 그때는 그 줄을 내지 않는다.
pub(super) fn must_do_of(path: &std::path::Path) -> Vec<String> {
    must_do_in(ui().lang, path)
}

pub(super) fn must_do_in(lang: remedy_sdk::i18n::Lang, path: &std::path::Path) -> Vec<String> {
    discover::peek(path)
        .map(|m| {
            m.must_do
                .iter()
                .filter_map(|t| t.get(lang.id()).or_else(|| t.get("en")).cloned())
                .collect()
        })
        .unwrap_or_default()
}

/// 꼭 할 일 줄 — `들여쓰기 + 꼭 할 일: 첫 줄`, 둘째 줄부터는 첫 줄의 글 머리에 맞춰 든다. 매니페스트 검증이 줄마다
/// [`remedy_sdk::validate::MUST_DO_MAX_WIDTH`] 칸 안을 지키므로 들여쓰기 4칸까지 80칸 안이다(시험이 잰다).
pub(super) fn must_do_lines(
    lines: &[String],
    indent: usize,
    lang: remedy_sdk::i18n::Lang,
) -> Vec<String> {
    let head = format!("{}{} ", " ".repeat(indent), lang.t("꼭 할 일:", "Must do:"));
    let pad = " ".repeat(term::width(&head));
    lines
        .iter()
        .enumerate()
        .map(|(i, l)| {
            if i == 0 {
                format!("{head}{l}")
            } else {
                format!("{pad}{l}")
            }
        })
        .collect()
}

/// 작업 뒤 화면에서 고를 줄 하나 — 글과, 고르면 갈 길([`guided::Next`]).
pub(super) struct Step {
    /// *해야 할 일* 인가 — 아니면 *필요하면*(오탐 복원 · 신고처럼 조건이 붙은 일).
    pub(super) must: bool,
    pub(super) label: String,
    pub(super) go: guided::Next,
}

/// 작업 뒤 화면의 덩어리 하나 — 룰 하나(또는 모두 검사)의 머리 · 꼭 할 일 · 고를 줄.
#[derive(Default)]
pub(super) struct Block {
    /// 룰 이름 — 룰이 여럿인 덩어리(찾은 것 모두 치료하기)에서 줄을 가른다.
    pub(super) title: Option<String>,
    pub(super) must_do: Vec<String>,
    pub(super) steps: Vec<Step>,
}

/// 룰 하나의 작업 뒤 덩어리 — 메뉴 줄([`next_steps`])을 그 자리에서 고를 줄로. **첫 줄이 해야 할 일**(메뉴 이름
/// 그대로)이고 나머지는 필요하면의 일이다 — 유지 확인이 먼저고 되돌리기 · 신고는 오탐일 때의 일이라 조건을 괄호로
/// 붙인다(되돌리기가 첫 줄이면 할 일 목록으로 읽혀 악성코드를 되살릴 수 있다 · v1.1.0 적대적 검토). **일부 실패 뒤에는
/// 해야 할 일이 없다** — 첫 줄(다시 검사)에 *까닭을 해결한 뒤* 라는 조건이 붙어, 메뉴 이름만 적으면 '남은 것을 치료'
/// 로 읽힌다(그 약속을 하지 않는 까닭은 [`next_steps`]). 그 메뉴에 서지 않거나 꺼진 줄은 내지 않는다.
pub(super) fn rule_block(
    flow: Flow,
    code: Code,
    treats: bool,
    rule: Option<&std::path::Path>,
) -> Block {
    rule_block_in(ui().lang, &guided::next_offer(), flow, code, treats, rule)
}

/// [`rule_block`] 의 몸 — 언어와 돌아갈 메뉴를 받는다(시험이 두 언어의 조립된 줄을 잰다).
pub(super) fn rule_block_in(
    lang: remedy_sdk::i18n::Lang,
    after: &menu::Offer,
    flow: Flow,
    code: Code,
    treats: bool,
    rule: Option<&std::path::Path>,
) -> Block {
    let conditional = code == Code::PartialFailure;
    let steps: Vec<Step> = next_steps(lang, flow, code, treats)
        .into_iter()
        .filter_map(|(why, l)| menu::line(l, after, lang).map(|(_, label)| (why, l, label)))
        .enumerate()
        .map(|(i, (why, l, label))| {
            let must = i == 0 && !conditional;
            Step {
                must,
                label: if must {
                    label
                } else {
                    format!("{label} ({why})")
                },
                go: guided::Next::Line(rule.map(std::path::Path::to_path_buf), l),
            }
        })
        .collect();
    // 꼭 할 일은 무언가를 찾았거나 바꾼 뒤의 일이다 — 깨끗한 결과 · 복원 뒤에는 싣지 않는다.
    let acted = matches!(
        (flow, code),
        (
            Flow::Scan | Flow::Treat | Flow::TreatAll | Flow::Verify,
            Code::FoundNotRemediated | Code::Remediated | Code::PartialFailure
        )
    );
    let must_do = match rule {
        Some(p) if acted => must_do_in(lang, p),
        _ => Vec::new(),
    };
    let title = rule
        .filter(|_| !steps.is_empty() || !must_do.is_empty())
        .and_then(|p| rule_label(lang, p));
    Block {
        title,
        must_do,
        steps,
    }
}

/// 회차를 고른 작업(이어서 하기 · 복원 · 신고) 뒤의 덩어리 — **메뉴를 연 룰의 이름 · 꼭 할 일을 싣지 않는다.** 회차 고르기는
/// 룰로 거르지 않아(`guided::unfinished_runs` · `restorable_runs` — 상태 폴더 하나에 모든 룰의 회차) 다른 룰의 회차를 이어서
/// 치료할 수 있다. 그때 메뉴를 연 룰의 꼭 할 일을 적으면 치료한 위협과 상관없는 조치를 시킨다(2026-12-09 검토). 고를 줄은
/// 전처럼 그 룰의 메뉴로 간다 — 회차 고르기가 다시 선다.
pub(super) fn for_a_run(mut b: Block) -> Block {
    b.title = None;
    b.must_do.clear();
    b
}

/// 룰의 화면 이름 — 화면 언어, 없으면 영어.
fn rule_label(lang: remedy_sdk::i18n::Lang, path: &std::path::Path) -> Option<String> {
    discover::peek(path).and_then(|m| m.name.get(lang.id()).or_else(|| m.name.get("en")).cloned())
}

/// 모두 검사 뒤의 덩어리 — **검사 뒤 한 화면**(목표 remedy_언어통일_콘솔안내 L6 (c)). 치료하는 룰이 찾았으면 *찾은 것
/// 모두 치료하기* 가 해야 할 일이고, 그런 룰이 둘 이상이면 룰마다 하나씩 치료하는 줄이 필요하면의 일로 선다(하나면 두
/// 줄이 같은 일이다). 빠른 검사가 디스크 전체 룰을 뺐으면 *정밀 검사* 가 마지막이다. 찾은 항목의 꼭 할 일은 위 요약이
/// 항목마다 적었다([`scan_all`]).
pub(super) fn scan_all_block(
    lang: remedy_sdk::i18n::Lang,
    treat: &[(String, std::path::PathBuf)],
    full_scan: bool,
) -> Block {
    let mut steps = Vec::new();
    if !treat.is_empty() {
        steps.push(Step {
            must: true,
            label: lang.pick(
                format!("찾은 것 모두 치료하기 (항목 {}개)", treat.len()),
                format!("Treat everything found ({} item(s))", treat.len()),
            ),
            go: guided::Next::TreatAll,
        });
    }
    if treat.len() > 1 {
        for (label, path) in treat {
            steps.push(Step {
                must: false,
                label: lang.pick(
                    format!("{label} 하나만 치료하기"),
                    format!("Treat only {label}"),
                ),
                go: guided::Next::Line(Some(path.clone()), menu::Line::Treat),
            });
        }
    }
    if full_scan {
        steps.push(Step {
            must: false,
            label: lang
                .t(
                    "정밀 검사 (디스크 전체까지 · 오래 걸릴 수 있습니다)",
                    "Full scan (whole disks too · can take a long time)",
                )
                .to_string(),
            go: guided::Next::FullScan,
        });
    }
    Block {
        title: None,
        must_do: Vec::new(),
        steps,
    }
}

/// 작업 뒤의 답 — 메뉴 고리가 이어 갈지.
pub(super) enum After {
    /// 메뉴로 돌아간다(고른 줄이 있으면 [`guided::queue`] 에 적혔다).
    Menu,
    /// Ctrl+C 두 번 — 세션을 끝낸다.
    End,
}

/// 작업이 끝나고 메뉴로 돌아간다 — 구분선 뒤에 결과의 뜻([`guidance`]) · 룰의 꼭 할 일 · **다음 할 일을 그 자리에서
/// 고르는 번호**(목표 remedy_언어통일_콘솔안내 L6 (b) · (c)).
///
/// 전에는 다음 할 일이 돌아갈 다른 화면의 번호를 가리켜(*"먼저 6. CWPdoor 제거를 고른 뒤: … — 3. …"*) 사람이 두 번
/// 골라야 했다. 이제 줄을 고르면 그 길로 곧바로 간다([`guided::Next`] — 메뉴에서 고른 것과 같은 길). **처음 강조와 빈
/// Enter 는 돌아가기다** — 지금까지의 *"Enter 를 누르면 메뉴로 돌아갑니다"* 와 같은 일이고 메뉴 하네스가 넣는 빈 줄이
/// 그대로 돈다. 고를 줄이 없으면 지금처럼 Enter 를 기다린다 — 메뉴가 곧바로 다시 서면 결과 줄이 창 밖으로 밀린다
/// (21줄 메뉴 · 30줄 창 · 2026-11-06 이미지). 이 함수는 메뉴 세션에서만 불린다(불변식 I7 — `main` 이 비터미널을 먼저 끝낸다).
pub(super) fn back_to_menu(flow: Flow, code: Code, treats: bool, blocks: &[Block]) -> After {
    let lang = ui().lang;
    let d = remedy_sdk::i18n::deco();
    outln!();
    outln!("{}", d.rule());
    let read = guidance(flow, code, treats);
    let shown: Vec<&Block> = blocks
        .iter()
        .filter(|b| !b.steps.is_empty() || !b.must_do.is_empty())
        .collect();
    let mut rows = screen_rows(read.as_deref(), &shown, lang);
    // 번호는 화면에 그린 차례다 — 덩어리마다 해야 할 일이 먼저, 필요하면이 뒤다(`screen_rows` 와 같은 차례).
    let steps: Vec<&Step> = shown.iter().flat_map(|b| steps_in_order(b)).collect();
    // 정보를 훔치는 악성코드를 찾은 작업 뒤 — 키가 저장되는 위치. 치료했으면 저절로 나오고, 언제든 끝줄로 다시 본다.
    let keys = key_screen::on().then(|| steps.len() + 1);
    if keys.is_some() {
        if rows.is_empty() {
            rows.push(term::Row::Text(lang.t("다음 할 일", "Next").to_string()));
        }
        rows.extend(key_screen::rows(lang));
        if key_screen::by_itself(flow, code) {
            term::enter(key_screen::before(lang));
            key_screen::show();
            outln!();
            outln!("{}", d.rule());
        }
    }
    if steps.is_empty() && keys.is_none() {
        for r in &rows {
            if let term::Row::Text(t) | term::Row::Group(t) = r {
                outln!("{t}");
            }
        }
        if !rows.is_empty() {
            outln!();
        }
        term::enter(lang.t(
            "Enter 를 누르면 메뉴로 돌아갑니다. ",
            "Press Enter to go back to the menu. ",
        ));
        return After::Menu;
    }
    loop {
        match term::choose_back(
            &rows,
            lang.t("메뉴로 돌아가기 (Enter)", "Back to the menu (Enter)"),
        ) {
            term::Answer::Num(0) | term::Answer::Invalid => return After::Menu,
            term::Answer::End => return After::End,
            // 보고 나면 같은 다음 할 일로 돌아온다 — 고르지 않은 일을 잃지 않게.
            term::Answer::Num(n) if Some(n) == keys => {
                key_screen::show();
                outln!();
                outln!("{}", d.rule());
            }
            term::Answer::Num(n) => {
                if let Some(s) = steps.get(n - 1) {
                    guided::queue(s.go.clone());
                }
                return After::Menu;
            }
        }
    }
}

/// 덩어리의 고를 줄을 화면 차례로 — 해야 할 일이 먼저, 필요하면이 뒤. 그리는 쪽([`screen_rows`])과 답을 읽는 쪽
/// ([`back_to_menu`])이 이것 하나로 센다 — 둘이 따로 세면 번호가 갈린다.
fn steps_in_order(b: &Block) -> impl Iterator<Item = &Step> {
    let must = b.steps.iter().filter(|s| s.must);
    must.chain(b.steps.iter().filter(|s| !s.must))
}

/// 작업 뒤 화면의 줄 — 머리(*다음 할 일*, 룰 하나면 그 이름까지) · 결과의 뜻 · 덩어리마다 꼭 할 일과 고를 줄(*해야 할 일*
/// · *필요하면* 묶음). 줄마다 80칸 안이다 — 메뉴 이름의 괄호 꼬리를 싣지 않는다(시험이 조립된 줄을 잰다).
pub(super) fn screen_rows(
    read: Option<&str>,
    blocks: &[&Block],
    lang: remedy_sdk::i18n::Lang,
) -> Vec<term::Row> {
    use term::Row;
    let mut rows = Vec::new();
    if read.is_none() && blocks.is_empty() {
        return rows;
    }
    let head = lang.t("다음 할 일", "Next");
    let one = match blocks {
        [b] => b.title.as_deref(),
        _ => None,
    };
    let dash = remedy_sdk::i18n::deco().dash();
    rows.push(Row::Text(match one {
        Some(t) => format!("{head}{dash}{t}"),
        None => head.to_string(),
    }));
    if let Some(r) = read {
        rows.push(Row::Text(format!("  {r}")));
    }
    for b in blocks {
        if one.is_none() {
            if let Some(t) = &b.title {
                rows.push(Row::Blank);
                rows.push(Row::Text(t.clone()));
            }
        }
        rows.extend(
            must_do_lines(&b.must_do, 2, lang)
                .into_iter()
                .map(Row::Text),
        );
        for (must, title) in [
            (true, lang.t("해야 할 일", "To do")),
            (false, lang.t("필요하면", "If needed")),
        ] {
            let items: Vec<&Step> = b.steps.iter().filter(|s| s.must == must).collect();
            if items.is_empty() {
                continue;
            }
            rows.push(Row::Group(title.to_string()));
            rows.extend(items.iter().map(|s| Row::Item(s.label.clone())));
        }
    }
    rows
}
