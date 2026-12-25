#Requires -Version 5.1
# 룰: leaderboardcoup-1-check-windows, leaderboardcoup-2-clean-windows, leaderboardcoup-3-clean-windows — 화면을 켠 룰 셋이다. 이 하네스를 고친 PR 의 CI 가 찾아 돌린다(Invoke-RuleHarness.ps1 · -Package · -LogDir)
# 룰마다의 하네스(필수 점검 ①)는 이름순으로 앞인 Invoke-LeaderboardcoupVerify.ps1 · …VerifyRemoval.ps1 이다 — 이 이름은 그 뒤에 오게 두었다.
# 입력: 없음
# rc 묶음: key-places
# 하네스 표: Windows 랩(러너 · 랩 VM) · 가상 콘솔(ConPTY) | 정보 탈취 악성코드를 찾은 뒤의 'API 키가 저장되는 위치' 화면(엔진 1.40.0 부터) — 위협이 없으면 나오지 않는가 · 검사만 했으면 고른 때만, 치료했거나 치료하다 멈췄으면 저절로 한 번 나오는가 · 사용자 여럿 · 열리지 않는 폴더 · 0곳 · 30줄 창에서 밀리지 않는가 · 키 값이 화면과 결과 폴더 · 상태 폴더 · 신고 묶음 어디에도 없는가 · 못 본 사용자 계정이 남으면 확인 필요(6)로 끝나는가
<#
.SYNOPSIS
    'API 키가 저장되는 위치' 화면과 못 본 사용자 계정의 6 을 랩에서 잰다 — 메뉴를 가상 콘솔에서 실제로 눌러 간다.

.DESCRIPTION
    `-Package` 는 `remedy-windows-x64` 폴더다(내려받아 푼 배포본 또는 개발 꾸러미). 그 remedy.exe 와 LeaderboardCoup 룰 셋만
    게스트에 옮겨 쓴다 — 룰이 많으면 고르는 화면이 창 밖으로 넘어가 번호를 읽을 수 없다. 받을 입력은 없다.

    랩 VM 과 GitHub 호스팅 러너(자기 자신) 둘 다에서 돈다. 개발 PC 자신에는 붙지 않는다(`Connect-LabVm` 의 가드).

    # 실검체도 실제 키도 없다

    위협은 무해한 자리 채우기다(레지스트리 값 하나 · 룰이 보는 이름의 글 파일 둘 — 돌지 않는다). 키 파일도 가짜다: 이 하네스가 만든
    폴더 `C:\remedy-homes` 의 가짜 사용자 셋(ProfileList 에 어느 기계에도 없는 SID)에 표지 글자 하나를 담은 파일을 놓는다. 환경 변수도
    가짜 이름 · 표지 글자다. 놓을 자리가 이미 있으면 건드리지 않고 멈춘다. 끝에 모두 치운다.

    # 무엇을 재나

      N  위협 없음 2 — 검사만 · 검사하고 치료하기 뒤에 화면도, 고르는 줄도 없다
      S  검사만 하기 6 — 저절로 나오지 않고 고르는 줄이 선다 · 고르면 위치가 나온다(사용자 셋 · 종류 · 환경 변수 이름) · 읽기를 막은 키
         파일도 찾은 것이다(열지 않는다) · 빈 파일과 다른 이름은 없다 · 열리지 않는 폴더를 적는다 · 본 뒤 같은 다음 할 일로 돌아온다
      W  창 크기 2 — 120칸 30줄 · 80칸 24줄에서 쪽마다 첫 줄이 창에 남고, 이어 붙이면 높은 창의 글과 같다
      T  검사하고 치료하기 3 — 치료 결과가 창에 남은 채 Enter 한 번을 기다린다 · 그 뒤 한 번 나온다 · 승인하지 않으면 고를 때만
      X  치료하다 멈춤 2 — 허용 목록을 읽지 못해 4 · 서명이 틀려 5 로 끝나도 저절로 나온다
      A  모두 검사 1 — '찾은 것 모두 치료하기' 에서 룰 셋이 함께 찾아도 한 번이다
      E  영어 1 — 같은 자리를 영어로 낸다(한글 0)
      Z  0곳 1 — 찾은 것이 없으면 '키가 없다는 뜻은 아닙니다' 와 할 일을 적는다(이 기계의 진짜 사용자 폴더에 그런 파일이 있으면 건너뛴다)
      L  남기지 않는다 2 — 표지 글자가 화면 · out · state · 신고 묶음에 없다 · 화면의 글이 파일에 없다. 키 파일의 바이트는 그대로다
      U  못 본 사용자 계정 4 — 사용자 폴더가 64개를 넘으면 6 과 그 폴더의 이름 · 넘친 항목의 폴더가 지워졌으면 0 · 모르는 종류의 계정은 6 ·
         그 폴더가 없으면 0
      C  치우기 1 — 놓은 것이 남지 않는다

    `-LogDir` 에 칸마다 화면과 summary.txt 를 남긴다. 끝줄은 `판정 N/T · 실패 M` 이다.
    종료 코드: 0 = 모든 칸 통과 · 1 = 하나라도 실패.

.EXAMPLE
    .\testbed\harness\host\Invoke-LeaderboardcoupVerifyScreen.ps1 -Package D:\dl\x\remedy-windows-x64 -LogDir D:\dl\keyplaces
#>
param(
    [Parameter(Mandatory = $true)][string] $Package,
    [Parameter(Mandatory = $true)][string] $LogDir,
    # rc 묶음이 표준 인자로 준다 — 받을 입력이 없어 쓰지 않는다.
    [string] $Inputs,
    [string] $VmAddress
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
. (Join-Path $PSScriptRoot 'VmSession.ps1')

$ruleIds = @('leaderboardcoup-1-check-windows', 'leaderboardcoup-2-clean-windows', 'leaderboardcoup-3-clean-windows')
$pkgRoot = (Resolve-Path -LiteralPath $Package).Path
$exe = Join-Path $pkgRoot 'remedy.exe'
foreach ($p in @($exe) + @($ruleIds | ForEach-Object { Join-Path $pkgRoot "plugins\$_\plugin.yaml" })) {
    if (-not (Test-Path -LiteralPath $p)) { throw "없다: $p" }
}
$logRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LogDir)
New-Item -ItemType Directory -Force $logRoot | Out-Null
[Environment]::CurrentDirectory = $logRoot
$utf8 = New-Object System.Text.UTF8Encoding $false
$summary = Join-Path $logRoot 'summary.txt'
[IO.File]::WriteAllText($summary, '', $utf8)
function Note([string] $line) { $line; [IO.File]::AppendAllText($summary, $line + "`n", $utf8) }

$pass = 0
$fail = 0
$total = 0
$skipped = @()
function Check([string] $id, [string] $what, [bool] $ok, [string] $evidence) {
    $script:total++
    if ($ok) { $script:pass++ } else { $script:fail++ }
    Note ('{0,-4} {1}  {2} — {3}' -f $id, $(if ($ok) { '통과' } else { '실패' }), $what, $evidence)
}

# 게스트의 도구 — 부를 때마다 같은 정의를 다시 읽는다(Invoke-Command 는 범위를 잇지 않는다). 가상 콘솔은 원격 세션의 전역에 둔다.
$guestTools = {
    $ErrorActionPreference = 'Stop'
    $g = 'C:\remedy-probe'
    $homes = 'C:\remedy-homes'
    $many = 'C:\remedy-homes-many'
    $secret = 'REMEDYLAB-NOT-A-KEY-5d1c'
    $profBase = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    $sidBase = 'S-1-5-21-1111111111-2222222222-3333333333'
    $people = [ordered]@{ "$sidBase-4991" = "$homes\alice"; "$sidBase-4992" = "$homes\bob"; 'S-1-12-1-1111111111-2222222222-3333333333-4993' = "$homes\carol" }
    $oddSid = 'S-1-99-1-4994'
    $userEnv = 'HKCU:\Environment'
    $pcEnv = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
    $evKey = 'HKCU:\Software\Microsoft\EventSystem'
    $runOnce = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    $bdFile = Join-Path $env:ProgramData 'Windows\Microsoft\RuntimeBroker.exe'
    $icmFile = Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\ICM\dxgibudget.exe'
    $ascii = [Text.Encoding]::ASCII
    # 가짜 키 파일 — 찾아야 하는 것.
    $keyFiles = @('alice\.claude\.credentials.json', 'alice\.ssh\id_ed25519', 'alice\.aws\credentials', 'alice\.npmrc', 'alice\.git-credentials',
        'alice\.cline\data\secrets.json', 'alice\.claude\settings.json', 'alice\.kube\config', 'alice\.cursor\mcp.json',
        'alice\AppData\Roaming\gcloud\application_default_credentials.json', 'alice\AppData\Roaming\GitHub CLI\hosts.yml',
        'bob\.codex\auth.json', 'bob\.codex\config.toml', 'bob\.gemini\oauth_creds.json', 'bob\.pypirc', 'bob\.cache\huggingface\token',
        'carol\.docker\config.json', 'carol\.openclaw\.env', 'carol\.claude.json', 'carol\.config\git\credentials')
    # 나오면 안 되는 것 — 빈 파일 · 공개 키 · 다른 이름 · 열리지 않는 폴더 안의 키.
    $otherFiles = @('alice\.ssh\id_ed25519.pub', 'alice\.ssh\known_hosts', 'bob\.ssh\id_rsa')
    $emptyFile = 'bob\.git-credentials'
    $lockedDir = 'bob\.ssh'
    # 읽기를 막은 키 파일 — 열지 않고 이름만 보므로 그래도 찾은 것이다.
    $lockedFile = 'alice\.aws\credentials'

    function Put([string] $path, [string] $text) {
        New-Item -ItemType Directory -Force (Split-Path -Parent $path) | Out-Null
        [IO.File]::WriteAllBytes($path, $ascii.GetBytes($text))
        if (-not (Test-Path -LiteralPath $path)) { throw "놓지 못했다: $path" }
    }
    # 콘솔 도구를 조용히 부른다 — PS 5.1 은 Stop 에서 표준 오류 한 줄에도 멈춘다. 종료 코드를 준다.
    function Invoke-Quiet([string] $tool, [string[]] $argv) {
        $ErrorActionPreference = 'Continue'
        & $tool @argv 2>&1 | Out-Null
        $LASTEXITCODE
    }
    function Add-Account([string] $sid, [string] $dir) {
        New-Item -Path "$profBase\$sid" -Force | Out-Null
        New-ItemProperty -LiteralPath "$profBase\$sid" -Name 'ProfileImagePath' -Value $dir -PropertyType ExpandString -Force | Out-Null
    }
    function Remove-Account([string] $sid) { if (Test-Path -LiteralPath "$profBase\$sid") { Remove-Item -LiteralPath "$profBase\$sid" -Recurse -Force } }
    function Remove-Tree([string] $dir) { if (Test-Path -LiteralPath $dir) { [IO.Directory]::Delete('\\?\' + $dir, $true) } }

    function New-Homes {
        foreach ($p in $people.GetEnumerator()) { Add-Account $p.Key $p.Value }
        foreach ($f in $keyFiles + $otherFiles) { Put "$homes\$f" "$secret $f" }
        Put "$homes\$emptyFile" ''
        # Everyone(S-1-1-0)의 읽기를 막는다 — 관리자도 목록을 받지 못한다. 끝에 푼다.
        if ((Invoke-Quiet 'icacls.exe' @("$homes\$lockedFile", '/deny', '*S-1-1-0:(R)')) -ne 0) { throw '키 파일의 읽기를 막지 못했다' }
        if ((Invoke-Quiet 'icacls.exe' @("$homes\$lockedDir", '/deny', '*S-1-1-0:(RD)')) -ne 0) { throw '폴더의 목록을 막지 못했다' }
        New-ItemProperty -LiteralPath $userEnv -Name 'REMEDYLAB_API_KEY' -Value $secret -PropertyType String -Force | Out-Null
        New-ItemProperty -LiteralPath $userEnv -Name 'REMEDYLAB_OTHER' -Value $secret -PropertyType String -Force | Out-Null
        New-ItemProperty -LiteralPath $pcEnv -Name 'REMEDYLAB_TOKEN' -Value $secret -PropertyType String -Force | Out-Null
    }
    function Remove-Homes {
        foreach ($p in @($lockedFile, $lockedDir)) { if (Test-Path -LiteralPath "$homes\$p") { [void](Invoke-Quiet 'icacls.exe' @("$homes\$p", '/remove:d', '*S-1-1-0')) } }
        Remove-Tree $homes
        foreach ($s in @($people.Keys)) { Remove-Account $s }
        foreach ($n in @('REMEDYLAB_API_KEY', 'REMEDYLAB_OTHER')) { Remove-ItemProperty -LiteralPath $userEnv -Name $n -ErrorAction SilentlyContinue }
        Remove-ItemProperty -LiteralPath $pcEnv -Name 'REMEDYLAB_TOKEN' -ErrorAction SilentlyContinue
    }
    # 위협의 자리 채우기 — 룰 셋이 모두 2 가 되는 가장 작은 꼴이다. 도는 것은 없다.
    function Add-Threat {
        Put $bdFile 'REMEDY-LAB placeholder'
        Put $icmFile 'REMEDY-LAB placeholder'
        if (-not (Test-Path -LiteralPath $evKey)) { New-Item -Path $evKey -Force | Out-Null }
        New-ItemProperty -LiteralPath $evKey -Name 'System' -Value 'example.invalid' -PropertyType String -Force | Out-Null
    }
    function Remove-Threat {
        foreach ($f in @($bdFile, $icmFile)) { if (Test-Path -LiteralPath $f) { [IO.File]::Delete($f) } }
        if (Test-Path -LiteralPath $evKey) { Remove-ItemProperty -LiteralPath $evKey -Name 'System' -ErrorAction SilentlyContinue }
        Remove-ItemProperty -LiteralPath $runOnce -Name 'remedy-verify' -ErrorAction SilentlyContinue
    }
    function Get-Leftover {
        foreach ($p in @($homes, $many, $bdFile, $icmFile) + @($people.Keys | ForEach-Object { "$profBase\$_" }) + "$profBase\$oddSid") { if (Test-Path -LiteralPath $p) { $p } }
        if ((Test-Path -LiteralPath $evKey) -and $null -ne (Get-Item -LiteralPath $evKey).GetValue('System')) { "$evKey\System" }
        foreach ($n in @('REMEDYLAB_API_KEY', 'REMEDYLAB_OTHER')) { if ($null -ne (Get-Item -LiteralPath $userEnv).GetValue($n)) { "$userEnv\$n" } }
        if ($null -ne (Get-Item -LiteralPath $pcEnv).GetValue('REMEDYLAB_TOKEN')) { "$pcEnv\REMEDYLAB_TOKEN" }
        foreach ($k in @(Get-ChildItem -LiteralPath $profBase | Where-Object { $_.PSChildName -like "$sidBase-5*" })) { $k.Name }
    }

    # ── 메뉴를 가상 콘솔에서 눌러 간다 ──
    $reHint = '로 고르고 Enter|to move, Enter to choose'
    $reBack = '메뉴로 돌아가기 \(Enter\)|Back to the menu \(Enter\)|메뉴로 돌아갑니다|go back to the menu'
    $reAsk = '진행하려면 y|to proceed'
    $reBefore = 'Enter 를 누르면 API 키|Press Enter to see where API keys'
    $reMore = '이어서 보여 드립니다|Press Enter for more'
    $reLast = '다음 할 일로 넘어갑니다|to go to what to do next'
    $reTitle = '^(API 키 · 토큰 · SSH 키:|API keys, tokens and SSH keys:)$'

    function Start-Menu([string] $lang, [int] $cols, [int] $rows) {
        $env:REMEDY_LANG = $lang
        Remove-Item Env:NO_COLOR -ErrorAction SilentlyContinue
        $global:kpCols = $cols
        $global:kpRows = $rows
        $global:kpFrom = 0L
        # 특권을 끄고 띄운다 — 켜져 있으면 막아 둔 폴더가 열린다. 치우는 일에 쓰므로 곧바로 되돌린다.
        $held = [OwnPrivileges]::DisableAll()
        try { $global:kpPty = [ScreenPty]::Start("$g\remedy.exe", $g, [int16] $cols, [int16] $rows) } finally { [OwnPrivileges]::Restore($held) }
        Wait-Screen '첫 화면' $reHint
    }
    function Send-Keys([string] $keys) { $global:kpFrom = $global:kpPty.Length; $global:kpPty.Send($keys) }
    function Wait-Screen([string] $what, [string] $pattern, [int] $limit = 240000) {
        if (-not $global:kpPty.WaitFor($pattern, $global:kpFrom, 700, $limit)) { throw "화면 '$what' 이 서지 않았다" }
    }
    function Get-Grid { [ScreenGrid]::Of($global:kpPty.Bytes(), $global:kpCols, $global:kpRows) }
    # 지금 창에 보이는 줄 — 커서가 선 줄까지.
    function Get-Shown { $s = Get-Grid; @($s.Visible[0..$s.CursorRow]) }
    # 시작부터 지금까지 그린 줄 전부(밀려 올라간 줄 · 보이는 줄).
    function Get-All { $s = Get-Grid; @($s.Lost) + @($s.Visible) }
    # 창에 보이는 고르는 화면에서 그 이름의 줄을 고른다.
    function Select-Item([string] $label) {
        $hit = @(Get-Shown | Where-Object { $_ -match '^\W*(\d+)\. ' -and $_.Contains($label) } | Select-Object -Last 1)
        if (-not $hit.Count) { throw "고르는 화면에 '$label' 줄이 없다" }
        [void]($hit[0] -match '^\W*(\d+)\. ')
        Send-Keys ($Matches[1] + "`r")
    }
    function Open-Task([string] $rule, [string] $task) {
        Select-Item $rule
        Wait-Screen '동작 고르기' $reHint
        Select-Item $task
    }
    # 키 위치 화면을 끝까지 넘긴다 — 쪽마다 창에 보인 줄. 끝나면 다음 할 일 앞에서 멈춘다(Enter 는 넣지 않는다).
    function Read-Pages {
        $pages = @()
        while ($true) {
            Wait-Screen '키 위치 화면' "$reMore|$reLast" 60000
            $shown = @(Get-Shown)
            $pages += [pscustomobject]@{ shown = $shown; bottom = $shown[-1] }
            if ($shown[-1] -match $reLast) { return $pages }
            if ($pages.Count -gt 20) { throw '키 위치 화면이 20쪽을 넘는다' }
            Send-Keys "`r"
        }
    }
    # 쪽마다 이 쪽의 줄 — 첫 쪽은 제목부터, 다음 쪽은 앞 쪽의 물음 뒤부터(그 물음이 밀려났으면 창의 맨 윗줄부터).
    function Get-PageLines($pages) {
        for ($i = 0; $i -lt $pages.Count; $i++) {
            $body = @($pages[$i].shown | Select-Object -SkipLast 1)
            $at = -1
            for ($n = 0; $n -lt $body.Count; $n++) { if ($body[$n] -match $(if ($i -eq 0) { $reTitle } else { $reMore })) { $at = $n } }
            if ($i -eq 0 -and $at -lt 0) { throw '첫 쪽의 제목이 창에 없다' }
            , @($(if ($i -eq 0) { $body[$at..($body.Count - 1)] } elseif ($at -lt 0) { $body } else { $body[($at + 1)..($body.Count - 1)] }))
        }
    }
    # 지금 고를 수 있는 줄 — 마지막 구분선 뒤의 번호 줄. 높은 창에는 앞 화면의 번호 줄도 남아 있다.
    function Get-Choices {
        $shown = @(Get-Shown)
        $from = 0
        for ($n = 0; $n -lt $shown.Count; $n++) { if ($shown[$n] -match '^(─|-){20,}') { $from = $n } }
        @($shown[$from..($shown.Count - 1)] | Where-Object { $_ -match '^\W*\d+\. ' } | ForEach-Object { ($_ -replace '^\W+', '').Trim() })
    }
    function Stop-Menu {
        foreach ($i in 1..8) {
            if ($global:kpPty.Exited) { break }
            $global:kpPty.Send("0`r")
            Start-Sleep -Milliseconds 600
        }
        $code = $global:kpPty.Finish(10000)
        $global:kpPty = $null
        $code
    }
}

function Invoke-Guest([scriptblock] $body, [object[]] $argv = @()) {
    Invoke-Command -Session $script:session -ArgumentList $guestTools.ToString(), $body.ToString(), $argv -ScriptBlock {
        param($tools, $body, $argv)
        . ([scriptblock]::Create($tools))
        & ([scriptblock]::Create($body)) @argv
    }
}
# 메뉴 회차 하나 — 본문이 낸 객체에 화면 전부(all)를 붙여 돌려주고, 실패해도 메뉴를 닫는다.
function Invoke-MenuRun([string] $tag, [scriptblock] $body, [object[]] $argv = @()) {
    $r = Invoke-Command -Session $script:session -ArgumentList $guestTools.ToString(), $body.ToString(), $argv -ScriptBlock {
        param($tools, $body, $argv)
        . ([scriptblock]::Create($tools))
        $res = $null
        $err = ''
        try { $res = & ([scriptblock]::Create($body)) @argv } catch { $err = $_.Exception.Message + ' (' + $_.InvocationInfo.ScriptLineNumber + ')' }
        $all = @()
        if ($global:kpPty) { try { $all = @(Get-All) } catch { $err += ' · 화면: ' + $_.Exception.Message }; [void](Stop-Menu) }
        [pscustomobject]@{ res = $res; err = $err; all = $all }
    }
    [IO.File]::WriteAllText((Join-Path $logRoot "$tag.txt"), ((@($r.all) -join "`n") + "`n" + $(if ($r.err) { "[멈춤] $($r.err)`n" } else { '' })), $utf8)
    $script:screens += (@($r.all) -join "`n")
    if ($r.err) { throw "$tag — $($r.err)" }
    $r
}
function Invoke-Remedy([string] $tag, [string[]] $argv) {
    $r = Invoke-GuestExe -Session $script:session -Path "$g\remedy.exe" -WorkingDirectory $g -Arguments $argv
    $screen = [string]$r.out + [string]$r.err
    [IO.File]::WriteAllText((Join-Path $logRoot "$tag.txt"), ("exit={0}`n{1}" -f $r.exit, $screen), $utf8)
    $script:screens += $screen
    [pscustomobject]@{ exit = $r.exit; screen = $screen }
}
function Join-Squeezed([object[]] $lines) { (@($lines) -join '') -replace '\s', '' }
# 칸 묶음 하나가 멈춰도 나머지를 잰다 — 멈춘 묶음은 실패로 센다.
function Section([string] $id, [scriptblock] $body) { try { . $body } catch { Check $id '묶음이 끝까지 돌았다' $false $_.Exception.Message } }

$addr = Resolve-LabValue $VmAddress 'windows_lab' 'windows_lab.network.ip' 'VmAddress'
$session = Connect-LabVm -VmAddress $addr
$g = 'C:\remedy-probe'
$placed = $false
$madeKey = $false
$screens = @()
$clean3 = 'LeaderboardCoup 악성코드 · 악성 스킬 제거'
$scanOnly = '검사만 하기'
$treat = '검사하고 치료하기'
$seeKeys = '저장되는 위치 보기'
try {
    $pre = @(Invoke-Guest { @(Get-Leftover) } | Where-Object { $_ })
    if ($pre.Count) { throw ('랩에 이미 있다 — 건드리지 않고 멈춘다: ' + ($pre -join ' · ')) }
    Note ("시작 {0}  꾸러미={1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $pkgRoot)
    $madeKey = Invoke-Guest {
        if (Test-Path -LiteralPath $g) { Remove-Tree $g }
        New-Item -ItemType Directory -Force "$g\plugins" | Out-Null
        -not (Test-Path -LiteralPath $evKey)
    }
    Copy-GuestFile -Session $session -Source $exe -Destination "$g\remedy.exe"
    foreach ($r in $ruleIds) { Copy-Item -LiteralPath (Join-Path $pkgRoot "plugins\$r") -Destination "$g\plugins" -ToSession $session -Recurse -Force }
    $ptySource = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\guest\ScreenPty.cs'))
    Invoke-Command -Session $session -ArgumentList $ptySource -ScriptBlock { param($s) if (-not ('ScreenPty' -as [type])) { Add-Type -TypeDefinition $s -Language CSharp } }

    # Z 를 먼저 — 가짜 사용자를 놓기 전이라 이 기계의 진짜 사용자뿐이다. 위협이 있어야 화면이 나온다.
    $placed = $true
    Section 'Z1' {
        Invoke-Guest { Add-Threat }
        $r = Invoke-MenuRun 'Z' {
            param($rule, $task, $see)
            Start-Menu 'ko' 120 200
            Open-Task $rule $task
            Wait-Screen '검사 뒤' $reBack
            Select-Item $see
            [pscustomobject]@{ lines = @(Get-PageLines @(Read-Pages) | ForEach-Object { $_ }) }
        } @($clean3, $scanOnly, $seeKeys)
        $text = @($r.res.lines) -join "`n"
        if ($text -match '(?m)^\s.*[A-Z]:\\' -or $text -match '_(API_KEY|TOKEN)\b') {
            $script:skipped += '0곳(이 기계에 진짜 자리가 있다)'
        } else {
            Check 'Z1' '0곳 — 키가 없다는 뜻이 아니라고 적고 할 일을 적는다' (($text -match '저장된 위치를 찾지 못했습니다\. 키가 없다는 뜻은 아닙니다\.\n쓰던 것은 모두 바꾸십시오\.') -and ($text -match '환경 변수\(이름만\)\n  못 찾음')) `
            ('줄 {0}개 · 못 찾음 {1}번' -f @($text -split "`n").Count, [regex]::Matches($text, '못 찾음').Count)
        }
    }

    Invoke-Guest { Remove-Threat; New-Homes }
    Section 'N' {
        foreach ($x in @(@('N1', $scanOnly), @('N2', $treat))) {
            $r = Invoke-MenuRun $x[0] {
                param($rule, $task)
                Start-Menu 'ko' 120 50
                Open-Task $rule $task
                Wait-Screen '작업 뒤' $reBack
                @(Get-Shown) -join "`n"
            } @($clean3, $x[1])
            $all = $r.all -join "`n"
            Check $x[0] "위협 없음 — '$($x[1])' 뒤에 화면도 고르는 줄도 없다" (($all -match '위협 0건') -and ($all -notmatch 'API 키|저장되는 위치')) `
            ('위협 0건 {0} · 키 글 {1}번' -f ($all -match '위협 0건'), [regex]::Matches($all, 'API 키|저장되는 위치').Count)
        }
    }

    Invoke-Guest { Add-Threat }
    $wide = @()
    Section 'S' {
        $r = Invoke-MenuRun 'S' {
            param($rule, $task, $see)
            Start-Menu 'ko' 160 200
            Open-Task $rule $task
            Wait-Screen '검사 뒤' $reBack
            $first = @(Get-All)
            $before = @(Get-Choices)
            Select-Item $see
            $pages = @(Read-Pages)
            $lines = @(Get-PageLines $pages | ForEach-Object { $_ })
            Send-Keys "`r"
            Wait-Screen '본 뒤의 다음 할 일' $reBack
            [pscustomobject]@{ first = $first; before = $before; pages = $pages.Count; lines = $lines; after = @(Get-Choices)
                env = Split-Path -Leaf $env:USERPROFILE; files = @($keyFiles | ForEach-Object { "$homes\$_" })
                none = @(@($otherFiles) + $emptyFile | ForEach-Object { "$homes\$_" }) + 'REMEDYLAB_OTHER'; locked = "$homes\$lockedDir"; denied = "$homes\$lockedFile" }
        } @($clean3, $scanOnly, $seeKeys)
        $v = $r.res
        $script:wide = @($v.lines)
        $firstText = $v.first -join "`n"
        Check 'S1' '검사만 했으면 저절로 나오지 않고, 다음 할 일 끝에 고르는 줄이 선다' (($firstText -notmatch '키가 저장되는 파일') -and (@($v.before | Where-Object { $_ -match "^\d+\. $seeKeys$" }).Count -eq 1)) `
        ('고르는 줄 [{0}]' -f ($v.before -join ' | '))
        $flat = Join-Squeezed $v.lines
        $miss = @($v.files | Where-Object { -not $flat.Contains(($_ -replace '\s', '')) })
        Check 'S2' "고르면 가짜 사용자 셋의 자리 $(@($v.files).Count)곳이 모두 나온다" ($miss.Count -eq 0) $(if ($miss.Count) { '없는 것 ' + ($miss -join ' · ') } else { '모두 있다' })
        Check 'S3' '환경 변수는 이름만 — 로그온한 사용자의 것과 시스템의 것' (($flat.Contains((($v.env + 'REMEDYLAB_API_KEY') -replace '\s', ''))) -and ($flat.Contains('(시스템)REMEDYLAB_TOKEN'))) `
        ((@($v.lines | Where-Object { $_ -match 'REMEDYLAB' }) -join ' | ').Trim())
        # 읽기를 막은 파일은 S2 에서 찾았다 — 여기서는 그것이 '열지 못한 위치' 에 들지 않는가를 본다.
        $tail = Join-Squeezed @($v.lines | Select-Object -Skip ([array]::IndexOf(@($v.lines), '열지 못한 위치 (직접 확인하십시오)')))
        Check 'S4' '목록이 열리지 않는 폴더는 열지 못한 위치에, 읽기를 막은 키 파일은 찾은 것에 든다' (($v.lines -contains '열지 못한 위치 (직접 확인하십시오)') -and $tail.Contains($v.locked) -and (-not $tail.Contains($v.denied))) `
        ('폴더 {0} · 파일 {1}' -f $tail.Contains($v.locked), $tail.Contains($v.denied))
        $bad = @($v.none | Where-Object { $p = $_; @($v.lines | Where-Object { $_.TrimEnd().EndsWith($p) }).Count })
        Check 'S5' '빈 파일 · 공개 키 · 열리지 않는 폴더 안의 키 · 다른 이름의 변수는 나오지 않는다' ($bad.Count -eq 0) $(if ($bad.Count) { $bad -join ' · ' } else { '0건' })
        Check 'S6' '본 뒤 같은 다음 할 일로 돌아온다' (($v.before -join '|') -eq ($v.after -join '|')) ('앞 {0}줄 · 뒤 {1}줄' -f @($v.before).Count, @($v.after).Count)
    }

    Section 'W' {
        foreach ($w in @(@('W1', 120, 30), @('W2', 80, 24))) {
            $r = Invoke-MenuRun $w[0] {
                param($rule, $task, $see, $cols, $rows)
                Start-Menu 'ko' $cols $rows
                Open-Task $rule $task
                Wait-Screen '검사 뒤' $reBack
                Select-Item $see
                $pages = @(Read-Pages)
                [pscustomobject]@{ n = $pages.Count; tall = @($pages | ForEach-Object { $_.shown.Count }); lines = @(Get-PageLines $pages | ForEach-Object { $_ }) }
            } @($clean3, $scanOnly, $seeKeys, $w[1], $w[2])
            $same = ($wide.Count -gt 0) -and ((Join-Squeezed $r.res.lines) -eq (Join-Squeezed $wide))
            Check $w[0] ('{0}칸 {1}줄 창 — 쪽으로 나뉘고 이어 붙이면 높은 창의 글과 같다(밀려난 줄 0)' -f $w[1], $w[2]) ($same -and ($r.res.n -ge 2)) ('쪽 {0} · 글자 같음 {1}' -f $r.res.n, $same)
        }
    }

    Section 'T' {
        $r = Invoke-MenuRun 'T1' {
            param($rule, $task)
            Start-Menu 'ko' 120 30
            Open-Task $rule $task
            Wait-Screen '승인' $reAsk
            Send-Keys "n`r"
            Wait-Screen '승인하지 않은 뒤' $reBack
            [pscustomobject]@{ choices = @(Get-Choices) }
        } @($clean3, $treat)
        $all = $r.all -join "`n"
        Check 'T3' '승인하지 않으면 저절로 나오지 않고 고르는 줄만 선다' (($all -notmatch '키가 저장되는 파일') -and (@($r.res.choices | Where-Object { $_ -match $seeKeys }).Count -eq 1)) ('고르는 줄 [{0}]' -f ($r.res.choices -join ' | '))
        $r = Invoke-MenuRun 'T2' {
            param($rule, $task)
            Start-Menu 'ko' 120 30
            Open-Task $rule $task
            Wait-Screen '승인' $reAsk
            Send-Keys "y`r"
            Wait-Screen '치료 뒤의 물음' $reBefore
            $held = @(Get-Shown)
            Send-Keys "`r"
            $pages = @(Read-Pages)
            Send-Keys "`r"
            Wait-Screen '다음 할 일' $reBack
            [pscustomobject]@{ held = $held; lines = @(Get-PageLines $pages | ForEach-Object { $_ }); choices = @(Get-Choices) }
        } @($clean3, $treat)
        $held = $r.res.held -join "`n"
        Check 'T1' '치료한 뒤 — 결과가 창에 남은 채 Enter 를 기다린다' (($held -match '결과 — ') -and ($held -notmatch '키가 저장되는 파일')) ((@($r.res.held | Where-Object { $_ -match '결과 — ' }) -join ' ').Trim())
        $all = $r.all -join "`n"
        Check 'T2' '그 뒤 한 번 나오고, 끝나면 고르는 줄이 남는다' (([regex]::Matches($all, '키가 저장되는 파일').Count -eq 1) -and ((Join-Squeezed $r.res.lines) -eq (Join-Squeezed $wide)) -and (@($r.res.choices | Where-Object { $_ -match $seeKeys }).Count -eq 1)) `
        ('화면 {0}번 · 고르는 줄 [{1}]' -f [regex]::Matches($all, '키가 저장되는 파일').Count, ($r.res.choices -join ' | '))
    }

    Section 'X' {
        Invoke-Guest { Add-Threat }
        foreach ($x in @(@('X1', '허용 목록을 읽지 못한다(4)', 'dir', '종료 코드 4'), @('X2', '허용 목록의 서명이 틀리다(5)', 'file', '종료 코드 5'))) {
            Invoke-Guest {
                param($kind)
                $p = "$g\state\allowlist.sig"
                if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force }
                if ($kind -eq 'dir') { New-Item -ItemType Directory -Force $p | Out-Null } else { Put $p 'not a signed list' }
            } @($x[2])
            $r = Invoke-MenuRun $x[0] {
                param($rule, $task)
                Start-Menu 'ko' 120 30
                Open-Task $rule $task
                Wait-Screen '멈춘 뒤의 물음' $reBefore
                Send-Keys "`r"
                $pages = @(Read-Pages)
                [pscustomobject]@{ lines = @(Get-PageLines $pages | ForEach-Object { $_ }) }
            } @($clean3, $treat)
            $all = $r.all -join "`n"
            Check $x[0] "치료하다 멈춤 — $($x[1]) · 저절로 나온다" (($all -match $x[3]) -and ($all -notmatch '진행하려면 y') -and ((Join-Squeezed $r.res.lines) -eq (Join-Squeezed $wide))) `
            ('{0} {1} · 화면 {2}번' -f $x[3], ($all -match $x[3]), [regex]::Matches($all, '키가 저장되는 파일').Count)
        }
        Invoke-Guest { Remove-Item -LiteralPath "$g\state\allowlist.sig" -Recurse -Force }
    }

    Section 'A' {
        Invoke-Guest { Add-Threat }
        $r = Invoke-MenuRun 'A' {
            Start-Menu 'ko' 120 60
            Select-Item '모두 검사만 하기'
            Wait-Screen '모두 검사 뒤' $reBack
            $scan = @(Get-All)
            Select-Item '찾은 것 모두 치료하기'
            Wait-Screen '승인' $reAsk
            Send-Keys "y`r"
            Wait-Screen '치료 뒤의 물음' $reBefore
            Send-Keys "`r"
            $pages = @(Read-Pages)
            Send-Keys "`r"
            Wait-Screen '다음 할 일' $reBack
            [pscustomobject]@{ scan = $scan; lines = @(Get-PageLines $pages | ForEach-Object { $_ }) }
        }
        $all = $r.all -join "`n"
        $n = [regex]::Matches($all, '키가 저장되는 파일').Count
        $found = [regex]::Match(($r.res.scan -join "`n"), '찾음 (\d+)').Groups[1].Value
        Check 'A1' "룰 셋이 함께 찾아도 '찾은 것 모두 치료하기' 뒤에 한 번이다" (($found -eq '3') -and ($n -eq 1) -and ((Join-Squeezed $r.res.lines) -eq (Join-Squeezed $wide))) ('찾은 룰 {0} · 화면 {1}번' -f $found, $n)
    }

    Section 'E' {
        Invoke-Guest { Add-Threat }
        $r = Invoke-MenuRun 'E' {
            Start-Menu 'en' 160 200
            Open-Task 'LeaderboardCoup Infostealer and Skill Removal' 'Scan only'
            Wait-Screen '검사 뒤' $reBack
            Select-Item 'See where they are stored'
            [pscustomobject]@{ lines = @(Get-PageLines @(Read-Pages) | ForEach-Object { $_ }) }
        }
        $en = $r.res.lines -join "`n"
        $places = { param($l) @(@($l) | ForEach-Object { [regex]::Matches($_, '[A-Z]:\\.*$') } | ForEach-Object { $_.Value }) -join '|' }
        Check 'E1' '영어 — 같은 자리를 한글 없이 낸다' (($en -notmatch '[\uAC00-\uD7A3]') -and ((& $places $r.res.lines) -eq (& $places $wide)) -and ($en -match 'Files that store keys')) ('줄 {0} · 한글 {1}' -f @($r.res.lines).Count, ($en -match '[\uAC00-\uD7A3]'))
    }

    Section 'L' {
        $b = Invoke-Guest {
            $run = @(Get-ChildItem -LiteralPath "$g\state" -Recurse -Filter '*.jsonl' -File | Sort-Object LastWriteTime | Select-Object -Last 1)
            [pscustomobject]@{ run = $(if ($run.Count) { $run[0].BaseName } else { '' }); names = @(Get-ChildItem -LiteralPath "$g\state" -Recurse -File | ForEach-Object { $_.FullName.Substring($g.Length) } | Select-Object -First 12) }
        }
        $list = Invoke-Remedy 'L-list' @('restore', '--list', '--state-dir', "$g\state")
        $id = [regex]::Match($list.screen, '\d{8}T\d{6}Z-[0-9a-f]+').Value
        if (-not $id) { $id = $b.run }
        $s = Invoke-Remedy 'L-bundle' @('support-bundle', '--run', $id, '--state-dir', "$g\state", '--out', "$g\report")
        $f = Invoke-Guest {
            $hit = @()
            $n = 0
            foreach ($file in @(Get-ChildItem -LiteralPath "$g\out", "$g\state", "$g\report" -Recurse -File -Force)) {
                $n++
                $bytes = [IO.File]::ReadAllBytes($file.FullName)
                # 1바이트 글자(UTF-8)와 2바이트 글자(UTF-16) 두 꼴로 본다.
                $texts = @([Text.Encoding]::UTF8.GetString($bytes), [Text.Encoding]::Unicode.GetString($bytes))
                foreach ($w in @($secret, 'REMEDYLAB_API_KEY', '저장되는 위치', '키가 저장되는 파일', '.credentials.json', 'id_ed25519')) {
                    if (@($texts | Where-Object { $_.Contains($w) }).Count) { $hit += "$w @ $($file.FullName.Substring($g.Length))" }
                }
            }
            # 치료 대상이 아닌 키 파일은 바이트가 그대로다 — 막아 둔 것은 푼 뒤에 읽는다.
            foreach ($p in @($lockedFile, $lockedDir)) { [void](Invoke-Quiet 'icacls.exe' @("$homes\$p", '/remove:d', '*S-1-1-0')) }
            $changed = @(@($keyFiles) + $otherFiles | Where-Object { [IO.File]::ReadAllText("$homes\$_") -ne "$secret $_" })
            [pscustomobject]@{ hit = $hit; files = $n; report = @(Get-ChildItem -LiteralPath "$g\report" -Recurse -File).Count; changed = $changed }
        }
        $onScreen = @($screens | Where-Object { $_.Contains('REMEDYLAB-NOT-A-KEY') }).Count
        Check 'L1' '표지 글자와 화면의 글이 어디에도 남지 않는다 — 화면 · out · state · 신고 묶음' (($s.exit -eq 0) -and ($f.report -gt 0) -and ($f.files -gt 20) -and (@($f.hit).Count -eq 0) -and ($onScreen -eq 0)) `
        ('파일 {0}개(신고 묶음 {1}) · 걸린 것 {2} · 화면 {3}개 중 {4}' -f $f.files, $f.report, $(if (@($f.hit).Count) { $f.hit -join ' · ' } else { '0' }), $screens.Count, $onScreen)
        Check 'L2' '키 파일의 바이트는 그대로다' (@($f.changed).Count -eq 0) $(if (@($f.changed).Count) { $f.changed -join ' · ' } else { '모두 같다' })
    }

    Invoke-Guest { Remove-Threat; Remove-Homes }
    Section 'U' {
        $count = Invoke-Guest { @(Get-ChildItem -LiteralPath $profBase | Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-' }).Count }
        # 이 기계의 진짜 계정까지 합쳐 66명 — 상한 64 를 둘 넘는다.
        $names = Invoke-Guest {
            param($n)
            foreach ($i in 1..$n) {
                $d = '{0}\u{1:d3}' -f $many, $i
                New-Item -ItemType Directory -Force $d | Out-Null
                Add-Account ('{0}-{1}' -f $sidBase, (5000 + $i)) $d
                $d
            }
        } @(66 - $count)
        $scan = { param($tag) Invoke-Remedy $tag @('scan', '--plugin', "$g\plugins\$($ruleIds[2])\plugin.yaml", '--out-dir', "$g\out\$tag", '--state-dir', "$g\state") }
        $r = & $scan 'U1'
        $two = @($names | Select-Object -Last 2)
        Check 'U1' '사용자 폴더 66개 — 넣지 못한 둘을 적고 확인 필요(6)' (($r.exit -eq 6) -and ($r.screen -match '사용자 계정 2개의 폴더는 검사하지 못했습니다') -and $r.screen.Contains($two[0]) -and $r.screen.Contains($two[1])) `
        ('종료 {0} · {1}' -f $r.exit, [regex]::Match($r.screen, '사용자 계정 \d+개[^\r\n]*').Value)
        Invoke-Guest { param($gone) foreach ($d in @($gone)) { [IO.Directory]::Delete($d) } } @(, @($names | Select-Object -First 2))
        $r = & $scan 'U2'
        Check 'U2' '그 가운데 둘의 폴더가 지워졌으면 남은 64개를 모두 보고 0' (($r.exit -eq 0) -and ($r.screen -notmatch '사용자 계정 \d+개의 폴더')) ('종료 {0}' -f $r.exit)
        Invoke-Guest {
            param($n)
            foreach ($i in 1..$n) { Remove-Account ('{0}-{1}' -f $sidBase, (5000 + $i)) }
            Remove-Tree $many
            New-Item -ItemType Directory -Force "$many\odd" | Out-Null
            Add-Account $oddSid "$many\odd"
        } @(66 - $count)
        $r = & $scan 'U3'
        Check 'U3' '모르는 종류의 계정 — 그 폴더와 SID 를 적고 확인 필요(6)' (($r.exit -eq 6) -and $r.screen.Contains('C:\remedy-homes-many\odd (S-1-99-1-4994)')) ('종료 {0} · {1}' -f $r.exit, [regex]::Match($r.screen, '사용자 계정 \d+개[^\r\n]*').Value)
        Invoke-Guest { Remove-Tree $many }
        $r = & $scan 'U4'
        Check 'U4' '그 폴더가 없으면 0' ($r.exit -eq 0) ('종료 {0}' -f $r.exit)
    }
}
catch {
    Check 'E0' '하네스가 끝까지 돌았다' $false $_.Exception.Message
}
finally {
    try {
        if ($session.State -ne 'Opened') { $session = Connect-LabVmRetrying -VmAddress $addr }
        if ($placed) {
            $left = @(Invoke-Guest {
                    param($key)
                    if ($global:kpPty) { [void](Stop-Menu) }
                    # 걸음 하나가 실패해도 나머지를 치운다 — 남은 것은 끝에서 다시 본다.
                    $steps = @(
                        { Remove-Threat },
                        { Remove-Homes },
                        { foreach ($k in @(Get-ChildItem -LiteralPath $profBase | Where-Object { $_.PSChildName -like "$sidBase-5*" })) { Remove-Account $k.PSChildName } },
                        { Remove-Account $oddSid },
                        { Remove-Tree $many },
                        { foreach ($d in @((Split-Path -Parent $bdFile), (Split-Path -Parent (Split-Path -Parent $bdFile)), (Split-Path -Parent $icmFile))) {
                                if ((Test-Path -LiteralPath $d) -and -not (Get-ChildItem -LiteralPath $d -Force | Select-Object -First 1)) { [IO.Directory]::Delete($d) }
                            } },
                        { if ($key -and (Test-Path -LiteralPath $evKey)) { $k = Get-Item -LiteralPath $evKey; if ($k.ValueCount -eq 0 -and $k.SubKeyCount -eq 0) { Remove-Item -LiteralPath $evKey -Force } } },
                        { Remove-Tree $g }
                    )
                    foreach ($step in $steps) { try { . $step } catch { } }
                    @(Get-Leftover)
                    if (Test-Path -LiteralPath $g) { $g }
                } @([bool]$madeKey) | Where-Object { $_ })
            Check 'C1' '치운 뒤 남은 것 0(가짜 사용자 · 키 파일 · 환경 변수 · 위협 자리 채우기)' ($left.Count -eq 0) $(if ($left.Count) { $left -join ' · ' } else { '없음' })
        }
    } catch {
        Check 'C1' '치운 뒤 남은 것 0' $false ('치우지 못했다: ' + $_.Exception.Message)
    } finally { Remove-PSSession $session -ErrorAction SilentlyContinue }
    Note ("끝 {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
    Note ('판정 {0}/{1} · 실패 {2}{3}' -f $pass, $total, $fail, $(if ($skipped.Count) { ' · 건너뜀 ' + ($skipped -join ' · ') } else { '' }))
}
if ($fail -gt 0 -or $total -eq 0) { exit 1 }
exit 0
