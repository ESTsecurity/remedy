#Requires -Version 5.1
# 하네스 표: GitHub 호스팅 Windows 러너 | README 화면 넷(첫 화면 · 빠른 검사 결과 · 치료 · 되돌리기)을 공개본으로 한국어 · 영어로 받는다 — 화면 받기 워크플로(`.github/workflows/screens.yml`)가 러너 랩 · 시연 감염 뒤 부른다
<#
.SYNOPSIS
    README 에 싣는 화면 넷을 **공개본으로** 받는다 — 목표 remedy_첫인상 E2 · E8 · 완료 기준 F4.

.DESCRIPTION
    러너는 창을 찍을 수 없다(데스크톱이 없다). 대신 가상 콘솔(ConPTY)이 내보내는 바이트를 그대로 받는다 — 글자 · 색 ·
    커서 이동이 다 들어 있고, `cargo xtask shots` 가 그것을 화면 격자로 되살려 SVG 로 그린다(공개 뒤 생성물 걸음).

    차례 — 언어(`-Langs`)마다 꾸러미를 새 폴더에 복사해 인자 없이 띄우고(그 폴더의 `state` 가 그 회차의 것이다):

      menu     첫 화면(검사할 항목 고르기)이 서고 멈춘 자리
      scan     1(빠른 검사) → 결과별 요약과 검사 뒤 한 화면(해야 할 일 '찾은 것 모두 치료하기' · 끝줄 '메뉴로 돌아가기
               (Enter)' 를 그 자리에서 고르는 방향키 화면)이 서고 멈춘 자리
      treat    Enter(처음 강조가 0 줄이라 돌아가기) → 첫 화면의 '찾은 것 모두 치료하기' 번호 → 바꿀 것 목록과 승인 물음이
               서고 멈춘 자리
      restore  y → Enter(작업 뒤 화면에서 돌아가기) → EvilAI 룰 → '치료 전으로 복원하기' → 회차 1 → y → '복원 완료' 가 서고
               멈춘 자리

    번호는 화면에서 읽는다(룰 수가 바뀌어도 맞는다). 화면을 기다리는 표지는 두 언어의 문구다 — 엔진이 그 문구를 바꾸면
    여기서 '화면이 서지 않았다' 로 멈추고 어느 화면인지 적는다.

    **감염된 랩 계정 자신의 원격 세션에서 돈다.** 시연 감염(`New-DemoMachine.ps1 -NoRevert` — 예약 작업 · Run 값 · 백신 예외 ·
    무해한 합성 페이로드)의 Run 값은 그 계정의 HKCU 에 있고, 수집기는 하이브가 실린(로그온한) 사용자의 값만 본다. 랩 VM 의
    화면과 같은 계정 이름(`test`)으로 세운다 — 그림 속 경로가 누출 검사의 시험 이름이다(`Initialize-RunnerLab.ps1 -Account test`).
    치료가 감염을 없애고 되돌리기가 되살리므로, 다음 언어의 회차도 같은 감염에서 시작한다.

    **실검체는 없다.** 러너에서만 돈다(`Assert-HostedRunner`) — 개발 PC 에서 치료를 돌리지 않는다.

.PARAMETER Package
    공개본을 푼 꾸러미 폴더(`remedy.exe` 와 `plugins\`).

.PARAMETER Out
    받은 것을 둘 폴더 — `meta.txt` · `<말>.raw` · `<말>.marks` · `<말>.steps.txt`.

.PARAMETER Cols
    가상 콘솔의 칸 수. 기본 124 — 엔진 1.29.1 은 창 폭 이상인 줄이 하나라도 있으면 룰 고르기를 줄 입력으로 그린다(가장 긴
    줄 121칸 · 1.29.2 에서 고침). 1.29.2 부터는 넓은 줄을 자르므로 어느 폭이든 방향키 화면이다.

.PARAMETER Rows
    가상 콘솔의 줄 수. 기본(0)은 꾸러미의 룰 수 + 30(적어도 50)이다. 메뉴는 창 높이 안에서만 넘겨 보이고 그 위의
    배너 다섯 줄은 그 밖이라, 창이 낮으면 첫 화면 그림의 배너 윗줄이 잘린다(2026-12-10 · 30줄 창에 메뉴 32줄). 룰
    하나가 메뉴 한 줄이고 나머지가 19줄이라 11줄이 남는다. 그래도 넘치면 `cargo xtask shots` 가 그리지 않고 멈춘다.
    나머지 화면 셋은 그 화면의 첫 줄부터 잘라 그리므로 창이 높아도 그림은 길어지지 않는다.

.PARAMETER Tag
    받은 공개본의 태그 — `meta.txt` 와 그림의 제목에 적는다.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File testbed\harness\host\Invoke-ReadmeScreens.ps1 -Package <푼 꾸러미> -Out <폴더> -Tag rules-2026.12.02.2
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory = $true)] [string] $Package,
    [Parameter(Mandatory = $true)] [string] $Out,
    [int] $Cols = 124,
    [int] $Rows = 0,
    [string[]] $Langs = @('ko', 'en'),
    [string] $Tag = '',
    [string] $LabRoot = 'C:\remedy-lab'
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'VmSession.ps1')
Assert-HostedRunner

$pkgRoot = (Resolve-Path -LiteralPath $Package).Path
foreach ($need in @('remedy.exe', 'plugins')) {
    if (-not (Test-Path -LiteralPath (Join-Path $pkgRoot $need))) { throw "꾸러미에 $need 가 없다: $pkgRoot" }
}
if ($Rows -le 0) {
    $ruleCount = @(Get-ChildItem -LiteralPath (Join-Path $pkgRoot 'plugins') -Directory |
            Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'plugin.yaml') }).Count
    $Rows = [Math]::Max(50, $ruleCount + 30)
}
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$outRoot = (Resolve-Path -LiteralPath $Out).Path
$utf8 = New-Object System.Text.UTF8Encoding $false

# 가상 콘솔 — 도우미는 guest/ScreenPty.cs 다(다른 화면 하네스와 함께 쓴다 · 그 파일의 머리말).
$ptySource = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\guest\ScreenPty.cs'))

# 랩 계정의 세션 안에서 도는 한 언어의 회차. 받은 바이트 · 찍은 자리 · 걸음 기록을 OutDir 에 쓴다.
$inner = {
    param($Exe, $Work, [int] $ConCols, [int] $ConRows, $Lang, $OutDir, $Source)
    $ErrorActionPreference = 'Stop'
    Add-Type -TypeDefinition $Source -Language CSharp
    $env:REMEDY_LANG = $Lang
    Remove-Item Env:NO_COLOR -ErrorAction SilentlyContinue
    $stepLog = New-Object System.Collections.ArrayList
    $markLog = New-Object System.Collections.ArrayList
    $reMenu = '로 고르고 Enter|to move, Enter to choose|번호를 고르십시오|Choose a number'
    # 작업 뒤 화면의 표지 — 고를 줄이 있으면 그 자리에서 고르는 화면의 끝줄 '0. 메뉴로 돌아가기 (Enter)', 없으면 전처럼
    # 'Enter 를 누르면 메뉴로 돌아갑니다.' 다(목표 remedy_언어통일_콘솔안내 L6 — 전에는 늘 뒤의 것이었다). 고르는 화면이라
    # 바닥에 첫 화면과 같은 안내 줄('로 고르고 Enter')도 서지만 그것으로 기다리지 않는다 — 그 줄로는 어느 고르는 화면이
    # 섰는지 가리지 못한다. '(Enter)' 가 붙은 줄은 작업 뒤 화면에만 있다(하위 화면의 0 줄에는 붙지 않는다). 그 화면의
    # 처음 강조가 0 줄이라 다음 Enter 한 번이 전과 같은 돌아가기다.
    $reBack = '메뉴로 돌아가기 \(Enter\)|Back to the menu \(Enter\)|메뉴로 돌아갑니다|go back to the menu'
    $reAsk = '진행하려면 y|to proceed'
    $script:from = 0L
    $pty = [ScreenPty]::Start($Exe, $Work, [int16] $ConCols, [int16] $ConRows)
    function Send-Keys([string] $Keys) { $script:from = $pty.Length; $pty.Send($Keys) }
    function Wait-Screen([string] $Name, [string] $Pattern, [int] $QuietMs, [int] $Limit) {
        $t0 = Get-Date
        $ok = $pty.WaitFor($Pattern, $script:from, $QuietMs, $Limit)
        $secs = [int]((Get-Date) - $t0).TotalSeconds
        [void]$stepLog.Add(("{0}`t{1}`t{2}s`t{3}B" -f $Name, $(if ($ok) { 'ok' } else { 'timeout' }), $secs, $pty.Length))
        if (-not $ok) { throw "화면 '$Name' 이 서지 않았다(표지 $Pattern · ${secs}초)" }
    }
    function Get-Number([string] $Pattern, [string] $What) {
        $txt = $pty.Plain($script:from)
        $m = [regex]::Match($txt, $Pattern)
        if (-not $m.Success) { throw "화면에 '$What' 줄이 없다" }
        $m.Groups[1].Value
    }
    function Set-Mark([string] $Name) { [void]$markLog.Add(('{0} {1}' -f $Name, $pty.Length)) }
    $failed = ''
    try {
        Wait-Screen 'menu' $reMenu 1500 120000
        if ($pty.Plain(0) -match '관리자 권한으로 다시 열기|Reopen as administrator') { throw '관리자 권한이 아니다 — 랩 세션의 토큰을 본다' }
        Set-Mark 'menu'
        Send-Keys "1`r"
        Wait-Screen 'scan' $reBack 2500 1800000
        Set-Mark 'scan'
        Send-Keys "`r"
        Wait-Screen 'menu-after-scan' $reMenu 1500 120000
        # 첫 화면의 그 줄만 — 꼬리 ' · 바꿀 것을 먼저 보여 드립니다' 앞까지 본다. Enter 를 받은 작업 뒤 화면이 고른 줄을 표시해
        # 다시 그려(안내 줄 없이) 그 '1. 찾은 것 모두 치료하기 (항목 N개)' 가 이 글자 안에서 먼저 나온다.
        $treatNo = Get-Number '(\d+)\. (찾은 것 모두 치료하기 \(항목 \d+개 [·|] |Treat everything found \(\d+ item\(s\) [·|] )' 'treat everything found'
        Send-Keys "$treatNo`r"
        Wait-Screen 'treat' $reAsk 2000 1800000
        Set-Mark 'treat'
        Send-Keys "y`r"
        Wait-Screen 'treated' $reBack 2500 1800000
        Send-Keys "`r"
        Wait-Screen 'menu-after-treat' $reMenu 1500 120000
        $ruleNo = Get-Number '(\d+)\. (EvilAI\(Locust\) 제거|EvilAI \(Locust\) Removal)' 'EvilAI rule'
        Send-Keys "$ruleNo`r"
        Wait-Screen 'tasks' $reMenu 1500 120000
        $undoNo = Get-Number '(\d+)\. (치료 전으로 복원하기|Undo a treatment)' 'undo a treatment'
        Send-Keys "$undoNo`r"
        Wait-Screen 'undo-pick' ($reAsk + '|' + $reMenu) 1500 120000
        if ($pty.Plain($script:from) -notmatch $reAsk) {
            Send-Keys "1`r"
            Wait-Screen 'undo-ask' $reAsk 1500 120000
        }
        Send-Keys "y`r"
        Wait-Screen 'restore' '복원 완료|restored\.' 2500 600000
        Set-Mark 'restore'
    } catch {
        $failed = $_.Exception.Message
    } finally {
        # 메뉴를 빠져나온다 — 화면이 멈춘 자리마다 Enter · 0 · 0 · Enter(창 붙잡기를 푼다).
        foreach ($k in @("`r", "0`r", "0`r", "`r")) {
            if ($pty.Exited) { break }
            $pty.Send($k)
            Start-Sleep -Milliseconds 2500
        }
        $code = $pty.Finish(15000)
        $utf = New-Object System.Text.UTF8Encoding $false
        [System.IO.File]::WriteAllBytes((Join-Path $OutDir "$Lang.raw"), $pty.Bytes())
        [System.IO.File]::WriteAllText((Join-Path $OutDir "$Lang.marks"), (($markLog -join "`n") + "`n"), $utf)
        [System.IO.File]::WriteAllText((Join-Path $OutDir "$Lang.steps.txt"), (($stepLog -join "`n") + "`n"), $utf)
    }
    [pscustomobject]@{ lang = $Lang; failed = $failed; exit = $code; marks = $markLog.Count }
}

$vmAddress = Resolve-LabValue '' 'windows_lab' 'windows_lab.network.ip' 'VmAddress'
$session = Connect-LabVm -VmAddress $vmAddress
$stage = Join-Path $LabRoot 'screens-out'
Remove-Item -Recurse -Force -LiteralPath $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $stage | Out-Null
$results = @()
try {
    foreach ($lang in $Langs) {
        Write-Step "화면 받기 — $lang (${Cols}칸 × ${Rows}줄)"
        $work = Join-Path $LabRoot "screens\$lang"
        Remove-Item -Recurse -Force -LiteralPath $work -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $work) | Out-Null
        Copy-Item -Recurse -LiteralPath $pkgRoot -Destination $work
        $r = Invoke-Command -Session $session -ScriptBlock $inner `
            -ArgumentList (Join-Path $work 'remedy.exe'), $work, $Cols, $Rows, $lang, $stage, $ptySource
        $results += $r
        foreach ($line in @(Get-Content -LiteralPath (Join-Path $stage "$lang.steps.txt") -Encoding UTF8 | Where-Object { $_ })) {
            Write-Host "    $line"
        }
        if ($r.failed) { Write-Bad "$lang — $($r.failed)" } else { Write-Ok "$lang — 찍은 화면 $($r.marks)장 · 종료 $($r.exit)" }
    }
} finally {
    Remove-PSSession -Session $session -ErrorAction SilentlyContinue
}

foreach ($f in @(Get-ChildItem -LiteralPath $stage -File)) {
    Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $outRoot $f.Name) -Force
}
[System.IO.File]::WriteAllText((Join-Path $outRoot 'meta.txt'), ("cols=$Cols`nrows=$Rows`ntag=$Tag`n"), $utf8)
$short = @($results | Where-Object { $_.failed -or $_.marks -ne 4 })
if ($short.Count -gt 0 -or $results.Count -ne $Langs.Count) {
    Write-Bad ("화면을 다 받지 못했다 — " + (($short | ForEach-Object { "$($_.lang): $($_.failed)" }) -join ' · '))
    exit 1
}
Write-Ok ("받았다 — " + ($Langs -join ' · ') + " 화면 넷씩 → $outRoot")
exit 0
