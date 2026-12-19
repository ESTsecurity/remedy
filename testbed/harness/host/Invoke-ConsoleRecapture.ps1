#Requires -Version 5.1
<#
.SYNOPSIS
    Windows 콘솔 재캡처 두 벌(한국어 · 영어)을 차례로 — 랩 VM 을 되돌리고, 지금 트리를 지어 받고, 다시 되돌린다.

.DESCRIPTION
    `Capture-Console.ps1 -Build` 를 한국어 · 영어로 한 번씩 부르고 앞뒤로 `Reset-Vm.ps1` 을 부른다 — 캡처는 감염을 세우고
    치료 · 복원까지 찍으므로 끝난 랩은 처음 상태가 아니다. 결과는 `testbed\harness\results\console-<스탬프>-win.txt` ·
    `console-<스탬프>-en-win.txt`(스탬프 기본: 지금 `yyyyMMdd-HHmm`). 그 다음은 `cargo xtask console-diff <두 파일>` 로
    기준선과 견주고, 의도한 줄만 달라졌으면 기준선을 갈아 끼운다(`docs/개발-안내.md` "출시 검증" · 긴급 경로의 미룬 검증).

    캡처의 출력은 길다 — 기록 파일로 받는다(`*>` 는 5.1 에서 UTF-16LE 로 쓴다 — `Out-File -Encoding utf8` 로). 리눅스
    컨테이너 일과 나란히 돌리지 않는다(랩 되돌리기와 컨테이너 묶음이
    겹치면 메모리가 모자랐다). 종료 코드: 0 = 넷(되돌리기 · 두 캡처 · 되돌리기) 모두 종료 0 · 1 = 하나라도 아니다 ·
    2 = `plugins\RULES-VERSION` 이 없거나, 엔진 출시 중인데 `cargo deny check` 가 실패했거나 cargo-deny 가 없다(시작하지 않았다).

    deny 먼저(2026-12-19) — 시작에 저장소 뿌리에서 `cargo deny check` 를 돌린다. 재캡처 뒤에 권고가 걸리면 의존을 올린 트리로
    재캡처와 커밋 전 검사를 되풀이한다(1.33.0 · 1.39.1). `Cargo.toml` 의 버전에 `v<버전>` 태그가 아직 없으면 엔진 출시 중으로 보고
    실패 · 도구 없음에 멈춘다(종료 2 — 권고면 의존 올림부터 하고 그 트리로 다시 부른다). 태그가 있으면(룰 출시의 미룬 재캡처 등)
    경고를 내고 이어 간다 — 실패면 deny 의 오류 줄과 경고 한 줄, 도구가 없으면 경고 한 줄. 통과면 `cargo deny check: 통과` 한 줄 — 캡처와 종료 코드는 그대로다. 리눅스
    `console-recapture.sh` 도 같은 규칙이다.

    룰 버전 줄 — 저장소에는 `plugins\RULES-VERSION` 이 없다(2026-11-21 부터 배포 잡이 꾸러미에 써 넣는다). 지은 꾸러미가 그
    파일을 실어야 화면 머리말이 공개본처럼 룰 버전을 적으므로, 부르기 전에 저장소 뿌리의 그 자리(커밋하지 않는다 · `.gitignore`)에
    공개한(또는 낼) 룰 버전 한 줄을 쓰고 끝나면 지운다. 없으면 그 줄이 빠진 캡처가 되어 기준선과 어긋난다 — 멈춘다.

.EXAMPLE
    .\testbed\harness\host\Invoke-ConsoleRecapture.ps1 2>&1 | Out-File -Encoding utf8 D:\dl\recapture.log
#>
param([string] $Stamp)
$ErrorActionPreference = 'Continue'
if (-not $Stamp) { $Stamp = Get-Date -Format 'yyyyMMdd-HHmm' }
$h = $PSScriptRoot
$repo = (Resolve-Path (Join-Path $h '..\..\..')).Path
$res = Join-Path $repo 'testbed\harness\results'
New-Item -ItemType Directory -Force $res | Out-Null
$rulesFile = Join-Path $repo 'plugins\RULES-VERSION'
if (-not (Test-Path -LiteralPath $rulesFile)) {
    "plugins\RULES-VERSION 이 없다 — 공개한(또는 낼) 룰 버전 한 줄을 써 두고 다시 부른다(커밋하지 않는 자리 · 끝나면 지운다)"
    exit 2
}
"룰 버전: $((Get-Content -LiteralPath $rulesFile -Raw).Trim())"
# deny 먼저 — 머리말의 '종료 코드' 2 와 그 아래 단락
$cargoVersion = ''
foreach ($cargoLine in [IO.File]::ReadAllLines((Join-Path $repo 'Cargo.toml'))) {
    if ($cargoLine -match '^version\s*=\s*"([^"]+)"') { $cargoVersion = $Matches[1]; break }
}
$engineRelease = $true
if ($cargoVersion -and (& git -C $repo tag --list "v$cargoVersion")) { $engineRelease = $false }
if (-not (Get-Command cargo-deny -ErrorAction SilentlyContinue)) {
    if ($engineRelease) {
        "cargo-deny 가 없다 — 엔진 출시 중(Cargo.toml $cargoVersion · v$cargoVersion 태그 없음)이라 재캡처 전에 cargo deny check 를 본다. cargo install cargo-deny --locked 뒤 다시 부른다"
        exit 2
    }
    "경고: cargo-deny 가 없어 cargo deny check 를 돌리지 못했다 — 엔진 출시 중이 아니라 이어 간다"
} else {
    Push-Location -LiteralPath $repo
    # -L error — 실패 때 오류만 보인다(경고까지면 중복 크레이트 경고로 약 3,000줄 · 종료 코드는 같다)
    $denyOut = & cargo deny -L error check 2>&1
    $denyCode = $LASTEXITCODE
    Pop-Location
    if ($denyCode -eq 0) {
        "cargo deny check: 통과"
    } else {
        $denyOut | ForEach-Object { if ($_ -is [System.Management.Automation.ErrorRecord]) { $_.Exception.Message } else { "$_" } }
        if ($engineRelease) {
            "cargo deny check 실패(종료 $denyCode) — 엔진 출시 중(Cargo.toml $cargoVersion)이다. 권고면 의존 올림부터 하고 그 트리로 다시 부른다(docs/개발-안내.md '출시 검증' 1)"
            exit 2
        }
        "경고: cargo deny check 실패(종료 $denyCode) — 엔진 출시 중이 아니라 이어 간다. 다음 엔진 출시 전에 고친다"
    }
}
$t0 = Get-Date
$failed = @()
function Step([string] $name, [scriptblock] $body) {
    $s = Get-Date
    "== $name  $((Get-Date).ToString('HH:mm:ss'))"
    $global:LASTEXITCODE = $null
    & $body
    $code = $LASTEXITCODE
    if ($code -ne 0) { $script:failed += $name }
    "   $name 종료 $code · $([int]((Get-Date) - $s).TotalSeconds)초"
}
$ko = Join-Path $res "console-$Stamp-win.txt"
$en = Join-Path $res "console-$Stamp-en-win.txt"
Step '되돌리기' { & (Join-Path $h 'Reset-Vm.ps1') 2>&1 }
Step '한국어 캡처' { & (Join-Path $h 'Capture-Console.ps1') -Build -Out $ko 2>&1 }
Step '영어 캡처' { & (Join-Path $h 'Capture-Console.ps1') -Build -Lang en -Out $en 2>&1 }
Step '다시 되돌리기' { & (Join-Path $h 'Reset-Vm.ps1') 2>&1 }
foreach ($f in $ko, $en) {
    if (Test-Path -LiteralPath $f) { '{0}  {1} 바이트' -f $f, (Get-Item -LiteralPath $f).Length }
    else { "없다: $f"; $failed += (Split-Path -Leaf $f) }
}
"모두 {0}초 · {1}" -f [int]((Get-Date) - $t0).TotalSeconds, $(if ($failed.Count) { '실패: ' + ($failed -join ', ') } else { '모두 종료 0' })
"다음: cargo xtask console-diff $ko $en"
if ($failed.Count) { exit 1 } else { exit 0 }
