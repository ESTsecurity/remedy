#Requires -Version 5.1
# 룰: evilai-locust — 묶어 낸 출시의 필수 점검 ① 과 PR CI 가 이 하네스를 찾아 돌린다(Invoke-RuleHarness.ps1 · -Package · -LogDir)
# 입력: 없음
# 하네스 표: Windows 랩(러너 · 랩 VM) | EvilAI(Locust) 제거 룰 — 그 꾸러미의 서명된 룰로 시연 게이트(Invoke-DemoVerify.ps1)를 돈다: 감염을 세워 검사 · 치료 · 되돌리기 · 다시 치료와 대본이 인용한 문구
<#
.SYNOPSIS
    EvilAI(Locust) 제거 룰(`evilai-locust`)의 룰 하네스 — 그 꾸러미의 서명된 룰로 시연 게이트를 돌고 그 판정으로 끝난다.

.DESCRIPTION
    `-Package` 는 `remedy-windows-x64` 폴더다(내려받아 푼 배포본, 또는 `New-DevPackage.ps1` 로 꾸린 개발 꾸러미). 그 안의
    `remedy.exe` 를 시연 게이트(`Invoke-DemoVerify.ps1 -Bin`)에 주면, 엔진이 1.29.0 이상인 꾸러미는 그 옆의
    `plugins\evilai-locust` 를 서명 파일까지 통째로 랩에 놓고 1 ~ 8단계를 그 룰로 선다(`New-DemoMachine.ps1 -Bin`) —
    판정 · 치료 · 되돌리기를 그 룰 그대로 잰다. 받을 입력은 없다(머리의 `# 입력: 없음`) — 감염은 무해한 합성 페이로드다
    (`New-DemoMachine.ps1` 머리말).

    이 룰에는 2026-12-10 까지 `# 룰:` 하네스가 없었다 — 룰은 매 묶음의 필수 점검 ②(시연 게이트) · ③(메뉴 하네스)이 랩 ·
    러너 모두에서 쟀지만, ①(바뀐 룰의 하네스 — `ci/batch.sh harnesses`)은 머리 줄로만 하네스를 찾아 이 룰을 고치면 PR CI 와
    출시가 '판정 파일을 고친 룰에 하네스가 없다' 로 멈췄다. 이 하네스는 ② 와 같은 길을 ① 의 꼴(`-Package` · `-LogDir` ·
    `# 입력:`)로 감싼다 — 새 판정 칸을 만들지 않는다. 머리에 `# rc 묶음:` 줄을 달지 않는다 — rc 묶음은 손으로 적은 `demo`
    단계(`Invoke-DemoVerify.ps1 -Bin` · `-DevPackage`)로 같은 게이트를 이미 돈다(`Invoke-RcBundle.ps1` 의 손 단계 목록).

    랩 VM(호스트에서 WinRM)과 GitHub 호스팅 러너(자기 자신 · `Initialize-RunnerLab.ps1` 뒤) 둘 다에서 돈다. 랩에서는
    시연 게이트가 랩을 스냅숏으로 되돌린 뒤 감염을 세운다. 러너에는 되돌릴 스냅숏이 없으므로 필수 점검 ②
    (`Invoke-EmergencyChecks.ps1 -Runner`)와 같이 되돌리지 않고 세운 뒤(`New-DemoMachine.ps1 -NoRevert`) 준비 없이 잰다
    (`Invoke-DemoVerify.ps1 -NoPrepare`). 러너인지는 GitHub 호스팅 Windows 러너의 환경 변수 셋으로 가린다(`VmSession.ps1` 의
    `Assert-HostedRunner` 와 같은 셋). 게이트는 대본을 끝까지 돌려 끝난 기계는 치료된 채다 — 랩은 다음 회차가 되돌리고,
    러너는 잡이 끝나면 버린다.

    판정: 시연 게이트의 종료 코드가 0 이고 마지막 `판정 N/N · 실패 0` 줄이 있어야 통과다(N 이 같다 — 필수 점검 ② 와 같은
    판정). 기록은 `-LogDir\demo.log`(줄마다 덧붙인다 — 잡 시한에 끊겨도 멈춘 자리가 남는다). `summary.txt` 는 이 하네스의
    한 줄 뒤에 시연 게이트의 실패 칸 줄과 끝의 `판정 …` 줄을 그대로 옮긴다 — 필수 점검 · PR CI 의 요약 걸음은
    `' 실패  |^판정 '` 꼴의 줄만 뽑는다(`.github/workflows/checks.yml` · `ci.yml`). 종료 코드: 0 = 통과 · 1 = 실패.

.PARAMETER Package
    푼 `remedy-windows-x64` 폴더.

.PARAMETER LogDir
    기록을 남길 폴더(회차마다 새 폴더).

.PARAMETER Inputs
    다른 룰 하네스와 같은 인자 꼴로 직접 부를 때 받기만 한다 — 받을 입력이 없어 쓰지 않는다(`Invoke-RuleHarness.ps1` 은
    이 하네스에 주지 않는다).

.EXAMPLE
    .\testbed\harness\host\Invoke-RuleHarness.ps1 -Harness testbed\harness\host\Invoke-EvilaiVerify.ps1 `
        -Package D:\dl\x\remedy-windows-x64 -LogDir D:\dl\evilai -Inputs D:\dl\inputs
#>
param(
    [Parameter(Mandatory = $true)][string] $Package,
    [Parameter(Mandatory = $true)][string] $LogDir,
    # 직접 부를 때 받기만 한다 — 받을 입력이 없어 쓰지 않는다.
    [string] $Inputs
)
$ErrorActionPreference = 'Stop'
# PS 5.1 의 진행 막대가 한국어 콘솔 버퍼를 읽다 넓은 글자에서 예외를 낸다(원격 복사가 그린다) — 끈다.
$ProgressPreference = 'SilentlyContinue'
$here = $PSScriptRoot

$pkgRoot = (Resolve-Path -LiteralPath $Package).Path
$exe = Join-Path $pkgRoot 'remedy.exe'
foreach ($p in @($exe, (Join-Path $pkgRoot 'plugins\evilai-locust\plugin.yaml'))) {
    if (-not (Test-Path -LiteralPath $p)) { throw "없다: $p" }
}
New-Item -ItemType Directory -Force $LogDir | Out-Null
$logPath = Join-Path (Resolve-Path -LiteralPath $LogDir).Path 'demo.log'
$summaryPath = Join-Path (Resolve-Path -LiteralPath $LogDir).Path 'summary.txt'
$utf8 = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllText($logPath, '', $utf8)

$onRunner = ($env:GITHUB_ACTIONS -eq 'true' -and $env:RUNNER_ENVIRONMENT -eq 'github-hosted' -and $env:RUNNER_OS -eq 'Windows')
$started = Get-Date
"시작 {0} · 꾸러미 {1} · {2}" -f $started.ToString('yyyy-MM-dd HH:mm:ss'), $pkgRoot, $(if ($onRunner) { '러너' } else { '랩 VM' })

# 시연 게이트의 출력은 길다 — 모든 스트림(`Write-Host` 의 정보 스트림까지 · `*>&1`)을 줄마다 기록 파일에 덧붙이고, 판정은
# 메모리에 모은 줄로 한다. 네이티브 stderr 한 줄에 멈추지 않게 이 덩이만 Continue 로 돈다(시연 게이트 안쪽은 제 오류를 throw 로
# 낸다 — 아래 catch 가 기록에 남긴다).
$lines = New-Object System.Collections.Generic.List[string]
function Add-LogLine([string] $s) {
    $lines.Add($s)
    [IO.File]::AppendAllText($logPath, $s + "`n", $utf8)
}
$code = 1
$savedPref = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    if ($onRunner) {
        # 종료 코드는 보지 않는다 — New-DemoMachine.ps1 은 exit 로 끝나지 않아 $LASTEXITCODE 에는 안에서 마지막으로 돈 네이티브
        # 명령의 값이 남는다(`Invoke-MenuVerify.ps1` · `Invoke-EmergencyChecks.ps1` 과 같다). 준비가 어긋나면 그 스크립트가
        # throw 하고 아래 catch 가 받는다.
        & (Join-Path $here 'New-DemoMachine.ps1') -Bin $exe -NoRevert *>&1 | ForEach-Object { Add-LogLine ([string]$_) }
        $global:LASTEXITCODE = $null
        & (Join-Path $here 'Invoke-DemoVerify.ps1') -NoPrepare -Bin $exe *>&1 | ForEach-Object { Add-LogLine ([string]$_) }
    } else {
        $global:LASTEXITCODE = $null
        & (Join-Path $here 'Invoke-DemoVerify.ps1') -Bin $exe *>&1 | ForEach-Object { Add-LogLine ([string]$_) }
    }
    # 시연 게이트는 exit 로 끝난다 — 종료 코드가 없으면(앞 값이 남지 않게 지웠다) 끝까지 가지 못한 것이다.
    $code = if ($null -eq $LASTEXITCODE) { 1 } else { [int]$LASTEXITCODE }
} catch {
    Add-LogLine "THROWN: $($_.Exception.Message)"
    $code = 1
} finally {
    $ErrorActionPreference = $savedPref
}

$verdict = $lines | Where-Object { $_ -match '판정 (\d+)/(\d+) · 실패 (\d+)' } | Select-Object -Last 1
$passed = [bool]($code -eq 0 -and $verdict -and $verdict -match '판정 (\d+)/(\d+) · 실패 0' -and $Matches[1] -eq $Matches[2])
$verdictText = if ($verdict) { ([string]$verdict).Trim() } else { '판정 줄 없음' }
$last = "evilai-locust {0} · 종료 {1} · {2} · {3}초 · 기록 {4}" -f $(if ($passed) { '통과' } else { '실패' }), $code, $verdictText,
    [int]((Get-Date) - $started).TotalSeconds, $logPath
# 요약 — 이 하네스의 한 줄, 시연 게이트의 실패 칸 줄, 끝의 판정 줄(요약 걸음이 뽑는 꼴).
$sum = New-Object System.Collections.Generic.List[string]
$sum.Add($last)
foreach ($l in $lines) { if ($l -match '^\s*실패\s') { $sum.Add($l.TrimEnd()) } }
$sum.Add($verdictText)
[IO.File]::WriteAllLines($summaryPath, $sum.ToArray(), $utf8)
$last
if ($passed) { exit 0 } else { exit 1 }
