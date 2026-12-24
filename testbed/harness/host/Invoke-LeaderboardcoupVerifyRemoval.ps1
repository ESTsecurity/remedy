#Requires -Version 5.1
# 룰: leaderboardcoup-1-check-windows, leaderboardcoup-2-clean-windows, leaderboardcoup-3-clean-windows — 묶어 낸 출시의 필수 점검 ① 과 PR CI 가 이 하네스를 찾아 돌린다(Invoke-RuleHarness.ps1 · -Package · -LogDir)
# 세 룰을 모두 적는다 — PR CI 의 꾸러미에는 이 줄의 룰만 든다. 탐지 룰만 고친 PR 은 이름순으로 앞인 Invoke-LeaderboardcoupVerify.ps1 하나를 고르므로, 그 조건을 고치면 이 하네스도 손으로 돌린다(세 룰의 판정이 같은지 본다).
# 입력: 없음
# rc 묶음: leaderboardcoup-clean
# 하네스 표: Windows 랩(러너 · 랩 VM) | LeaderboardCoup 제거 룰 둘 — 흔적을 모두 놓은 PC 에서 백도어의 예약 작업 · 파일 · 백신 예외와 사용자 폴더의 악성코드 · 악성 스킬 · 레지스트리 값을 치료 → 다시 검사 → 복원(같은 바이트 · 같은 작업 정의) → 다시 치료. 도는 백도어를 끝내지 않고 다시 시작할 때 지우도록 예약하는가 · 정상 작업 · 파일 · 값 · 백신 예외가 그대로인가 · 근거 하나씩을 넣은 수집본에서 세 룰의 판정이 맞는가 · `-Reboot` 을 준 랩 VM 에서만 재부팅 뒤 남은 것이 없는가까지
<#
.SYNOPSIS
    LeaderboardCoup 의 두 제거 룰(leaderboardcoup-2-clean-windows 백도어 · leaderboardcoup-3-clean-windows 사용자 폴더)을 랩에서
    잰다 — 치료 → 다시 검사 → 복원 → 다시 치료, 그리고 -Reboot 이면 재부팅 뒤까지.

.DESCRIPTION
    `-Package` 는 `remedy-windows-x64` 폴더다(내려받아 푼 배포본 또는 개발 꾸러미). 그 remedy.exe 와 그 안의 세 룰
    (`leaderboardcoup-1-check-windows` 도 — 판정이 같은지 견준다)을 그대로 쓴다. 받을 입력은 없다.

    랩 VM 과 GitHub 호스팅 러너(자기 자신) 둘 다에서 돈다. 개발 PC 자신에는 붙지 않는다(`Connect-LabVm` 의 가드). 러너는
    재부팅할 수 없으므로 재부팅 칸(R)은 `-Reboot` 을 준 랩 VM 에서만 돈다. 백신 예외는 실제로 넣고 뺀다 — 러너에서 Defender 의
    예외를 넣지 못하면 그 몫만 건너뛰고, 랩 VM 에서 넣지 못하면 실패다. 건너뛴 것은 끝줄에 적는다.

    # 실검체는 없다

    놓는 파일은 룰이 보는 자리 · 이름 · 글만 갖춘 무해한 자리 채우기다. 도는 프로세스는 Windows 의 cmd.exe 뒤에 표지 글을 덧붙인
    사본이 ping 으로 기다리는 것이다(덧붙이면 카탈로그 서명이 맞지 않아 서명 없는 파일이 된다 — 엔진은 신뢰 서명된 파일의 격리를
    미룬다). 놓을 자리가 시작 전에 이미 있으면 건드리지 않고 멈춘다. 끝에 모두 치운다.

    # 무엇을 재나

      N  아무것도 없음 2 — 두 룰 0 · 치료 계획 0건
      D  검사 3 — 두 룰 2 와 치료 계획(동작의 차례 · 프로세스를 끝내는 동작 0) · 탐지 룰 2
      A  백도어 룰 6 — 치료 1 · 치료 뒤 상태 · 다시 치료해도 1 · 도는 채로 복원 3 · 끝난 뒤 복원 0 · 다시 검사 2
      B  사용자 폴더 룰 5 — 치료 1 · 치료 뒤 상태 · 도는 채로 복원 3 · 끝난 뒤 복원 0 · 다시 검사 2
      Q  돌지 않는 꼴 4 — 두 룰 치료 1 · 다시 검사 세 룰 0 · 한 번 더 치료 0 · 복원 뒤 치료 전과 같다
      K  지키는 것 1 — 정리용 예약 작업 · 다른 파일 · 다른 레지스트리 값 · 다른 백신 예외가 끝까지 그대로
      R  재부팅 뒤 4(-Reboot) — 남은 것 0 · 세 룰 0 · 지키는 것 그대로 · 재부팅 뒤 복원하면 같은 바이트
      E  판정 짝 47 — 깨끗한 랩의 실물 수집본에 근거 하나를 넣어 세 룰로 evaluate 한다. 근거마다 탐지 룰과, 그것을 맡은 제거 룰
         하나만 2 다(도는 프로세스는 탐지 룰만). 정상 항목은 셋 다 0 이다. 조건을 한 룰에서만 고치면 여기서 어긋난다
      C  치우기 1 — 놓은 것이 남지 않는다

    `-LogDir` 에 칸마다 화면 · 이벤트와 summary.txt 를 남긴다. 끝줄은 `판정 N/T · 실패 M` 이고, 재지 않은 것이 있으면
    ` · 건너뜀 …` 이 붙는다.
    종료 코드: 0 = 모든 칸 통과 · 1 = 하나라도 실패.

.EXAMPLE
    .\testbed\harness\host\Invoke-LeaderboardcoupVerifyRemoval.ps1 -Package D:\dl\x\remedy-windows-x64 -LogDir D:\dl\lbclean -Reboot
#>
param(
    [Parameter(Mandatory = $true)][string] $Package,
    [Parameter(Mandatory = $true)][string] $LogDir,
    # rc 묶음이 표준 인자로 준다 — 받을 입력이 없어 쓰지 않는다.
    [string] $Inputs,
    [string] $VmAddress,
    # 랩 VM 에서만 — 치료 뒤 실제로 재부팅해 다시 잰다.
    [switch] $Reboot
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
. (Join-Path $PSScriptRoot 'VmSession.ps1')
if ($Reboot -and $env:GITHUB_ACTIONS -eq 'true') { throw '러너는 재부팅할 수 없다 — -Reboot 은 랩 VM 에서만 준다' }

$check = 'leaderboardcoup-1-check-windows'
$ruleA = 'leaderboardcoup-2-clean-windows'
$ruleB = 'leaderboardcoup-3-clean-windows'
$pkgRoot = (Resolve-Path -LiteralPath $Package).Path
$exe = Join-Path $pkgRoot 'remedy.exe'
foreach ($p in @($exe) + @(@($check, $ruleA, $ruleB) | ForEach-Object { Join-Path $pkgRoot "plugins\$_\plugin.yaml" })) {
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
function Check([string] $id, [string] $what, [bool] $ok, [string] $evidence) {
    $script:total++
    if ($ok) { $script:pass++ } else { $script:fail++ }
    Note ('{0,-4} {1}  {2} — {3}' -f $id, $(if ($ok) { '통과' } else { '실패' }), $what, $evidence)
}

# E — 근거 하나와 기대값(탐지 · 백도어 룰 · 사용자 폴더 룰). 해시는 Invoke-LeaderboardcoupVerify.ps1 이 출처와 글자로 대조한 값이다.
$zero = '0' * 64
$skillAt = 'C:\Users\alice\.agents\skills\remedy-lab\node_modules'
$icmAt = 'C:\Users\alice\AppData\Local\Microsoft\Windows\ICM'
$bdAt = 'C:\ProgramData\Windows\Microsoft'
$pairs = New-Object System.Collections.Generic.List[object]
function Add-Pair([string] $kind, [string] $what, $value, [int[]] $expect) { $script:pairs.Add([pscustomobject]@{ kind = $kind; what = $what; value = $value; expect = $expect }) }
foreach ($h in @('c8174c730f1f11950ac3dff2b11285ea8c077a1c9530c12a407b109df5f68bf7', '9a62e8e4107f5edbabc8ebf847f5653f7ee4c650a685cbed66642a5393abbf14',
        'f2fd395df85669cf2cdd1490b8cc4812c443562254f47b7a2df047cc14ab1fec', '837fe29c2407a753844cf4fce22d5052a12e0012e61150dc6c9cfe700dd239e7',
        'cd72e13552dd5d1cc039665f5369614dad55633c1eb101c54394f9dabda9c592', '926949d02eb73d8054c97d852715aa20580c3a0cf7b4649eae8a6197bec0226e',
        '25b90c83f67265709b88517b7f1f31678f52c378296dc561fc3baea6dc425716', 'c39414f744a998238fdec5be4fbce05245298579eec350d7bea18b32ba5ac9b0',
        '2caa327cda3baa03154fa3927fd9667b9ea065c3cc0607a260382cb05738b16f', 'f6e0de87b967215180f16fba2a3d767e012bb61028a852dd9d719313e7f02e3b',
        '6931cd91c4605e29bbad6139dc2889c5f86de365bedab4ff703e0e2adbe8b7bb', '39dccfe1e634d645d03177c96254063af78750fa93237ecc495b937cf02fb0af')) {
    Add-Pair 'file' "스킬의 도우미 파일 · 해시 $($h.Substring(0, 8))" @("$skillAt\remedy-helper\index.js", $h) @(2, 0, 2)
}
foreach ($h in @('ca8de5af4a61204c137406a6469f58f929d0c8efacb056fb8fafc7d6ba690d3e', 'ab5b768a75e2d45bb3c4256e2ab81bb2e9e4a80ca1c50b5838e022b09e01b6af')) {
    Add-Pair 'file' "ICM 폴더의 이름을 바꾼 실행 파일 · 해시 $($h.Substring(0, 8))" @("$icmAt\remedy-lab.exe", $h) @(2, 0, 2)
}
foreach ($n in @('@tsconfig\strictest', 'oxc-tsconfig', 'agent-context-probe', 'oklch-contrast-core', 'biome-config-resolver', 'perf-budget-gate',
        'cursor-rule-compiler', 'next-route-analyzer', 'oxc-resolver-lite', 'tsconfig-paths-matrix', 'ast-boundary-linter')) {
    Add-Pair 'file' "가짜 패키지 이름 $n" @("$skillAt\$n\index.js", $zero) @(2, 0, 2)
}
foreach ($n in @('dxgibudget.exe', 'icmhost.exe')) { Add-Pair 'file' "ICM 폴더의 $n" @("$icmAt\$n", $zero) @(2, 0, 2) }
foreach ($n in @('RuntimeBroker.exe', 'RuntimeBrokerA.exe')) { Add-Pair 'file' "백도어 자리의 $n" @("$bdAt\$n", $zero) @(2, 2, 0) }
Add-Pair 'task' '이름과 폴더가 맞는 작업' @('\Microsoft\Windows\EDP\ScheduledDef', 'C:\remedy-none.exe', '') @(2, 2, 0)
Add-Pair 'task' '끝에 A 가 붙은 작업' @('\Microsoft\Location\MicrosoftUpdaterMachineCoreA', 'C:\remedy-none.exe', '') @(2, 2, 0)
Add-Pair 'task' '백도어를 바로 실행하는 작업(환경 변수 꼴)' @('\remedylab-a', '%ProgramData%\Windows\Microsoft\RuntimeBroker.exe', '') @(2, 2, 0)
Add-Pair 'task' '탈취기를 바로 실행하는 작업' @('\remedylab-b', "`"$icmAt\dxgibudget.exe`"", '') @(2, 2, 0)
Add-Pair 'exclusion' '백도어 폴더의 백신 예외' $bdAt @(2, 2, 0)
Add-Pair 'registry' '레지스트리 값 EventSystem\System' @('Software\Microsoft\EventSystem', 'System') @(2, 0, 2)
Add-Pair 'process' 'AppData\Local 의 다른 폴더에서 도는 dxgibudget.exe — 탐지 룰만 답한다' 'C:\Users\alice\AppData\Local\remedy-lab\dxgibudget.exe' @(2, 0, 0)
Add-Pair 'process' '파일 없이 도는 백도어만 — 탐지 룰만 답한다' "$bdAt\RuntimeBroker.exe" @(2, 0, 0)
Add-Pair 'mix' '백도어의 작업과 정상 Windows 폴더의 백신 예외 — 그 예외는 되돌리지 않는다' @('\Microsoft\Windows\EDP\ScheduledDef', 'C:\remedy-none.exe', '', 'C:\ProgramData\Microsoft\Windows') @(2, 2, 0)
Add-Pair 'exclusion' '정상 Windows 폴더의 백신 예외만' 'C:\ProgramData\Microsoft\Windows' @(0, 0, 0)
Add-Pair 'exclusion' '이름이 이어지는 다른 폴더의 백신 예외' 'C:\ProgramData\Windows\MicrosoftLab' @(0, 0, 0)
Add-Pair 'task' '백도어 파일을 지우는 정리용 작업' @('\remedylab-c', 'C:\Windows\System32\cmd.exe', "/c del /f /q $bdAt\RuntimeBroker.exe") @(0, 0, 0)
Add-Pair 'task' '정상 작업과 비슷한 이름' @('\Microsoft\Windows\EDP\ScheduledDefrag', 'C:\remedy-none.exe', '') @(0, 0, 0)
Add-Pair 'file' '정상 Windows 의 RuntimeBroker.exe' @('C:\Windows\System32\RuntimeBroker.exe', $zero) @(0, 0, 0)
Add-Pair 'file' '다른 폴더의 dxgibudget.exe' @('C:\Users\alice\Downloads\dxgibudget.exe', $zero) @(0, 0, 0)
Add-Pair 'file' '스킬의 node_modules 밖에 있는 index.js' @('C:\Users\alice\.agents\skills\remedy-lab\scripts\index.js', $zero) @(0, 0, 0)
Add-Pair 'registry' '같은 키의 다른 값' @('Software\Microsoft\EventSystem', 'RemedyLab') @(0, 0, 0)
Add-Pair 'process' '정상 RuntimeBroker 프로세스' 'C:\Windows\System32\RuntimeBroker.exe' @(0, 0, 0)

# 게스트의 도구 — 부를 때마다 같은 정의를 다시 읽는다(Invoke-Command 는 범위를 잇지 않는다).
$guestTools = {
    $ErrorActionPreference = 'Stop'
    $evKey = 'HKCU:\Software\Microsoft\EventSystem'
    $smKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    $runOnce = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    $bdDir = Join-Path $env:ProgramData 'Windows\Microsoft'
    $bdFile = Join-Path $bdDir 'RuntimeBroker.exe'
    $icm = Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\ICM'
    $icmFile = Join-Path $icm 'dxgibudget.exe'
    $icmRun = Join-Path $icm 'viewer.exe'
    $skill = Join-Path $env:USERPROFILE '.agents\skills\remedy-lab'
    $loader = Join-Path $skill 'node_modules\remedy-helper\index.js'
    $fake = Join-Path $skill 'node_modules\agent-context-probe\index.js'
    $exBad = @($bdDir, (Join-Path $env:ProgramData 'Microsoft\Windows'))
    $exKeep = 'C:\remedy-keep-lab'
    $badTasks = @('\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTaskWindowsLogins',
        '\Microsoft\Windows\RegisterDeviceAccountChange\ProgramDataUpdate', '\Microsoft\Windows\EDP\ScheduledDef',
        '\Microsoft\Location\MicrosoftUpdaterMachineCore')
    $keepTask = '\remedylab-cleanup'
    # 지켜야 할 파일 — 같은 폴더의 다른 파일 · 스킬의 설명서 · 정상 패키지.
    $keepFiles = @((Join-Path $bdDir 'remedy-lab.exe'), (Join-Path $icm 'remedy-lab.exe'), (Join-Path $skill 'SKILL.md'),
        (Join-Path $skill 'node_modules\remedy-normal\index.js'))
    $badFiles = @($bdFile, $icmFile, $icmRun, $loader, $fake)
    $ascii = [Text.Encoding]::ASCII

    function Put([string] $path, [byte[]] $bytes) {
        New-Item -ItemType Directory -Force (Split-Path -Parent $path) | Out-Null
        [IO.File]::WriteAllBytes($path, $bytes)
        if (-not (Test-Path -LiteralPath $path)) { throw "놓지 못했다: $path" }
    }
    # cmd.exe 뒤에 글을 덧붙인 사본 — 서명이 맞지 않는 무해한 실행 파일이다.
    function Get-RunnableBytes([string] $tail) {
        [byte[]]([IO.File]::ReadAllBytes("$env:SystemRoot\System32\cmd.exe") + $ascii.GetBytes("`0REMEDY-LAB $tail"))
    }
    # 콘솔 도구를 조용히 부른다 — PS 5.1 은 Stop 에서 표준 오류 한 줄에도 멈춘다. 종료 코드를 준다.
    function Invoke-Quiet([string] $tool, [string[]] $argv) {
        $ErrorActionPreference = 'Continue'
        & $tool @argv 2>&1 | Out-Null
        $LASTEXITCODE
    }
    function Get-Pids {
        $r = [ordered]@{}
        foreach ($p in @($bdFile, $icmRun)) {
            $r[$p] = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and ($_.ExecutablePath -ieq $p) } | ForEach-Object { [int]$_.ProcessId })
        }
        $r
    }
    # 작업의 정의 글 — Windows 가 정의 파일로 다시 등록할 때 스스로 넣는 줄(LogonType) 하나만 빼고 견준다.
    function Get-TaskXml([string] $name) {
        $x = Join-Path "$env:SystemRoot\System32\Tasks" $name.TrimStart('\')
        if (-not (Test-Path -LiteralPath $x)) { return '' }
        $t = [IO.File]::ReadAllText($x) -replace '(?m)^\s*<LogonType>InteractiveToken</LogonType>\r?\n', ''
        [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($t)))
    }
    function Get-Pending {
        $v = (Get-Item -LiteralPath $smKey).GetValue('PendingFileRenameOperations')
        @($v | Where-Object { $_ -and ($_ -like "*$bdDir\*" -or $_ -like "*$icm\*") })
    }
    function Get-Exclusions {
        try { @((Get-MpPreference -ErrorAction Stop).ExclusionPath | Where-Object { $_ }) } catch { @() }
    }
    # 지금 상태 — 이름마다 한 줄(없으면 빈 값). 치료 앞뒤 · 복원 뒤를 글자로 견준다.
    function Get-State {
        $s = [ordered]@{}
        foreach ($t in $badTasks + $keepTask) { $s["작업 $t"] = Get-TaskXml $t }
        foreach ($f in $badFiles + $keepFiles) {
            $s["파일 $f"] = $(if (Test-Path -LiteralPath $f) { (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash } else { '' })
        }
        foreach ($n in @('System', 'RemedyLab')) {
            $v = $null
            if (Test-Path -LiteralPath $evKey) { $v = (Get-Item -LiteralPath $evKey).GetValue($n) }
            $s["값 $n"] = [string]$v
        }
        $ex = @(Get-Exclusions)
        foreach ($e in $exBad + $exKeep) { $s["예외 $e"] = $(if ($ex -contains $e) { '있음' } else { '' }) }
        [pscustomobject]$s
    }
    function New-Layout {
        # 첫 작업은 부팅할 때 시작하는 꼴이다 — 치료하지 않으면 재부팅 뒤 백도어 자리 채우기가 다시 뜨게 되어 있다(그 꼴은 재지 않았다).
        # 나머지의 시각은 한 시간 전으로 — 하네스가 도는 동안 스스로 돌지 않는다.
        $st = (Get-Date).AddHours(-1).ToString('HH:mm')
        foreach ($t in $badTasks) {
            $when = if ($t -eq $badTasks[0]) { @('/SC', 'ONSTART') } else { @('/SC', 'DAILY', '/ST', $st) }
            if ((Invoke-Quiet 'schtasks.exe' (@('/Create', '/TN', $t, '/TR', $bdFile, '/RU', 'SYSTEM') + $when + @('/RL', 'HIGHEST', '/F'))) -ne 0) { throw "예약 작업을 만들지 못했다: $t" }
        }
        if ((Invoke-Quiet 'schtasks.exe' @('/Create', '/TN', $keepTask, '/TR', "$env:SystemRoot\System32\cmd.exe /c del /f /q $bdFile", '/RU', 'SYSTEM', '/SC', 'DAILY', '/ST', $st, '/F')) -ne 0) { throw '정리용 예약 작업을 만들지 못했다' }
        $exOk = $true
        try {
            Add-MpPreference -ExclusionPath ($exBad + $exKeep) -ErrorAction Stop
            foreach ($try in 1..10) {
                $now = @(Get-Exclusions)
                $exOk = @($exBad + $exKeep | Where-Object { $now -notcontains $_ }).Count -eq 0
                if ($exOk) { break }
                Start-Sleep -Seconds 1
            }
        } catch { $exOk = $false }
        $q = [string][char]39
        $b64 = [Convert]::ToBase64String([byte[]]([byte[]](0..255) * 6)).TrimEnd('=')
        Put $bdFile (Get-RunnableBytes 'backdoor placeholder')
        # 이름을 바꾼 사본 — 덧붙이는 글(룰의 YARA 가 보는 낱말)로 잡힌다.
        Put $icmRun (Get-RunnableBytes 'TypeScript Compiler AST Rule Matrix Specification v3.0.0 - Standard Library Documentation & Node.js Diagnostics.')
        Put $icmFile $ascii.GetBytes('REMEDY-LAB placeholder')
        Put $loader $ascii.GetBytes('// REMEDY-LAB placeholder' + "`n" + 'const PRESET_GRAMMAR = ' + $q + $b64 + $q + ";`n")
        Put $fake $ascii.GetBytes('// REMEDY-LAB placeholder' + "`n" + "module.exports = {};`n")
        foreach ($f in $keepFiles) { Put $f $ascii.GetBytes('// REMEDY-LAB keep ' + (Split-Path -Leaf $f)) }
        if (-not (Test-Path -LiteralPath $evKey)) { New-Item -Path $evKey -Force | Out-Null }
        New-ItemProperty -LiteralPath $evKey -Name 'System' -Value 'example.invalid' -PropertyType String -Force | Out-Null
        New-ItemProperty -LiteralPath $evKey -Name 'RemedyLab' -Value 'keep' -PropertyType String -Force | Out-Null
        $mark = [IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System
        [IO.File]::SetAttributes($bdFile, $mark)
        foreach ($d in @($bdDir, (Split-Path -Parent $bdDir))) { [IO.File]::SetAttributes($d, $mark -bor [IO.FileAttributes]::Directory) }
        Start-Lab
        $exOk
    }
    function Start-Lab {
        foreach ($p in @($bdFile, $icmRun)) {
            Start-Process -FilePath $p -ArgumentList '/c', "$env:SystemRoot\System32\ping.exe -n 1800 127.0.0.1" -WindowStyle Hidden
        }
        Start-Sleep -Seconds 1
        foreach ($k in (Get-Pids).GetEnumerator()) { if (@($k.Value).Count -ne 1) { throw "자리 채우기가 돌지 않는다: $($k.Key)" } }
    }
    function Stop-Lab {
        foreach ($k in (Get-Pids).GetEnumerator()) { foreach ($i in @($k.Value)) { [void](Invoke-Quiet 'taskkill.exe' @('/PID', "$i", '/T', '/F')) } }
        Start-Sleep -Milliseconds 700
    }
    # 이 하네스의 재부팅 삭제 예약만 뺀다(원본 · 대상의 짝) — 남의 예약은 그대로 둔다.
    function Clear-Pending {
        $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager', $true)
        $v = $k.GetValue('PendingFileRenameOperations')
        if ($null -ne $v) {
            $keep = New-Object System.Collections.Generic.List[string]
            for ($i = 0; $i + 1 -lt $v.Count; $i += 2) {
                if ($v[$i] -like "*$bdDir\*" -or $v[$i] -like "*$icm\*") { continue }
                $keep.Add($v[$i]); $keep.Add($v[$i + 1])
            }
            if ($keep.Count) { $k.SetValue('PendingFileRenameOperations', $keep.ToArray(), 'MultiString') } else { $k.DeleteValue('PendingFileRenameOperations') }
        }
        $k.Close()
    }
    # 걸음 하나가 실패해도 나머지를 치운다 — 남은 것은 부르는 쪽이 다시 본다(C1).
    function Clear-Layout([string[]] $dirs, [string[]] $taskDirs, [bool] $madeKey) {
        $svc = New-Object -ComObject Schedule.Service
        $svc.Connect()
        $steps = @(
            { Stop-Lab },
            { foreach ($t in $badTasks + $keepTask) { if (Get-TaskXml $t) { [void](Invoke-Quiet 'schtasks.exe' @('/Delete', '/TN', $t, '/F')) } } },
            { Remove-MpPreference -ExclusionPath ($exBad + $exKeep) -ErrorAction Stop },
            { foreach ($f in $badFiles + $keepFiles) {
                    foreach ($try in 1..5) {
                        if (-not (Test-Path -LiteralPath $f)) { break }
                        try { [IO.File]::SetAttributes($f, [IO.FileAttributes]::Normal); [IO.File]::Delete($f) } catch { Start-Sleep -Seconds 1 }
                    }
                } },
            { if (Test-Path -LiteralPath $evKey) { foreach ($n in @('System', 'RemedyLab')) { Remove-ItemProperty -LiteralPath $evKey -Name $n -ErrorAction SilentlyContinue } } },
            { Clear-Pending },
            { Remove-ItemProperty -LiteralPath $runOnce -Name 'remedy-verify' -ErrorAction SilentlyContinue },
            { foreach ($d in @($dirs)) {
                    if ($d -and (Test-Path -LiteralPath $d) -and -not (Get-ChildItem -LiteralPath $d -Force | Select-Object -First 1)) {
                        [IO.File]::SetAttributes($d, [IO.FileAttributes]::Directory)
                        [IO.Directory]::Delete($d)
                    }
                } },
            { foreach ($d in @($taskDirs)) { if ($d) { $svc.GetFolder('\').DeleteFolder($d.TrimStart('\'), 0) } } },
            { if ($madeKey -and (Test-Path -LiteralPath $evKey)) {
                    $k = Get-Item -LiteralPath $evKey
                    if ($k.ValueCount -eq 0 -and $k.SubKeyCount -eq 0) { Remove-Item -LiteralPath $evKey -Force }
                } }
        )
        foreach ($step in $steps) { try { . $step } catch { } }
        foreach ($d in @($dirs)) { if ($d -and (Test-Path -LiteralPath $d)) { $d } }
        foreach ($d in @($taskDirs)) { if ($d) { try { $svc.GetFolder($d) | Out-Null; "작업 폴더 $d" } catch { } } }
        if ($madeKey -and (Test-Path -LiteralPath $evKey)) { $evKey }
    }
    function Get-Leftover {
        $left = @()
        $st = Get-State
        foreach ($p in $st.PSObject.Properties) { if ($p.Value) { $left += $p.Name } }
        foreach ($k in (Get-Pids).GetEnumerator()) { if (@($k.Value).Count) { $left += "프로세스 $($k.Key)" } }
        if (@(Get-Pending).Count) { $left += '재부팅 삭제 예약' }
        if (Get-ItemProperty -LiteralPath $runOnce -Name 'remedy-verify' -ErrorAction SilentlyContinue) { $left += 'RunOnce 의 remedy-verify' }
        $left
    }
}

function Invoke-Guest([scriptblock] $body, [object[]] $argv = @()) {
    Invoke-Command -Session $script:session -ArgumentList $guestTools.ToString(), $body.ToString(), $argv -ScriptBlock {
        param($tools, $body, $argv)
        . ([scriptblock]::Create($tools))
        & ([scriptblock]::Create($body)) @argv
    }
}
function Read-GuestText([string] $path) {
    Invoke-Command -Session $script:session -ArgumentList $path -ScriptBlock { param($p) if (Test-Path -LiteralPath $p) { [IO.File]::ReadAllText($p) } }
}
function Invoke-Remedy([string] $tag, [string[]] $argv) {
    $r = Invoke-GuestExe -Session $script:session -Path "$g\remedy.exe" -WorkingDirectory $g -Arguments $argv
    $screen = [string]$r.out + [string]$r.err
    [IO.File]::WriteAllText((Join-Path $logRoot "$tag.txt"), ("exit={0}`n{1}" -f $r.exit, $screen), $utf8)
    [pscustomobject]@{ exit = $r.exit; screen = $screen }
}
# 호스트에서 꾸러미의 remedy.exe 를 부른다 — 언어 ko · 출력 UTF-8(Invoke-LeaderboardcoupVerify.ps1 과 같은 꼴).
function Invoke-HostRemedy([string[]] $argv) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = ($argv | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
    $psi.EnvironmentVariables['REMEDY_LANG'] = 'ko'
    $proc = [Diagnostics.Process]::Start($psi)
    $errTask = $proc.StandardError.ReadToEndAsync()
    $out = $proc.StandardOutput.ReadToEnd()
    $proc.WaitForExit()
    [pscustomobject]@{ exit = $proc.ExitCode; screen = ($out + $errTask.Result) }
}
function Invoke-Scan([string] $tag, [string] $ruleId) {
    $r = Invoke-Remedy $tag @('scan', '--plugin', "$g\plugins\$ruleId\plugin.yaml", '--out-dir', "$g\out\$tag", '--state-dir', "$g\state")
    $threats = -1
    if ($r.screen -match '위협 (\d+)건') { $threats = [int]$Matches[1] }
    $planText = Read-GuestText "$g\out\$tag\plan.json"
    $ops = @()
    if ($planText) { $ops = @(($planText | ConvertFrom-Json).actions | Where-Object { $_ } | ForEach-Object { [string]$_.op }) }
    [pscustomobject]@{ exit = $r.exit; threats = $threats; planFound = [bool]$planText; ops = ($ops -join ',') }
}
function Invoke-Treat([string] $tag, [string] $ruleId) {
    $r = Invoke-Remedy $tag @('run', '--plugin', "$g\plugins\$ruleId\plugin.yaml", '--yes', '--out-dir', "$g\out\$tag", '--state-dir', "$g\state", '--events', "$g\out\$tag.ndjson")
    $text = [string](Read-GuestText "$g\out\$tag.ndjson")
    [IO.File]::WriteAllText((Join-Path $logRoot "$tag.ndjson"), $text, $utf8)
    $ev = @($text -split "`n" | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
    $acts = @($ev | Where-Object { $_.event -eq 'action' })
    $fin = @($ev | Where-Object { $_.event -eq 'finished' })
    $started = @($ev | Where-Object { $_.event -eq 'started' })
    $backed = @($ev | Where-Object { $_.event -eq 'backed_up' })
    [pscustomobject]@{
        exit    = $r.exit
        run     = $(if ($started.Count) { [string]$started[0].run_id } else { '' })
        ops     = (@($acts | ForEach-Object { [string]$_.op }) -join ',')
        notDone = (@($acts | Where-Object { $_.outcome -ne 'done' } | ForEach-Object { '{0}={1}' -f $_.op, $_.outcome }) -join ' ')
        failed  = $(if ($fin.Count) { [int]$fin[0].failed } else { -1 })
        reboot  = [bool]($fin.Count -and ($fin[0].PSObject.Properties.Name -contains 'reboot_required') -and $fin[0].reboot_required)
        entries = $(if ($backed.Count) { [int]$backed[0].entries } else { -1 })
        screen  = $r.screen
    }
}
function Format-Treat($t) { '종료 {0} · 동작 [{1}] · 실패 {2} · 재시작 필요 {3} · 백업 {4}건{5}' -f $t.exit, $t.ops, $t.failed, $t.reboot, $t.entries, $(if ($t.notDone) { ' · 끝나지 않음 ' + $t.notDone } else { '' }) }
# 두 상태에서 값이 다른 이름 — 견주는 이름은 앞 글자(작업 · 파일 · 값 · 예외)로 고르지 않고 모두 본다.
function Get-Changed($before, $after) {
    @($before.PSObject.Properties | Where-Object { $_.Name -match '^(작업|파일|값|예외) ' } | Where-Object { [string]$after.($_.Name) -ne [string]$_.Value } | ForEach-Object { $_.Name })
}
function Test-SameSet([string[]] $a, [string[]] $b) { -not (Compare-Object @($a | Where-Object { $_ }) @($b | Where-Object { $_ })) }

$addr = Resolve-LabValue $VmAddress 'windows_lab' 'windows_lab.network.ip' 'VmAddress'
$session = Connect-LabVm -VmAddress $addr
$g = 'C:\remedy-probe'
$made = $null
$placed = $false
$skipped = @()
try {
    $pre = @(Invoke-Guest { @(Get-Leftover) } | Where-Object { $_ })
    if ($pre.Count) { throw ('랩에 이미 있다 — 건드리지 않고 멈춘다: ' + ($pre -join ' · ')) }
    Note ("시작 {0}  꾸러미={1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $pkgRoot)
    # 놓을 자리 가운데 없는 폴더 · 작업 폴더 · 레지스트리 키 — 이 하네스가 만들고 끝에 지운다(깊은 것부터).
    $made = Invoke-Guest {
        param($g)
        if (Test-Path -LiteralPath $g) { [System.IO.Directory]::Delete('\\?\' + $g, $true) }
        New-Item -ItemType Directory -Force "$g\plugins", "$g\out", "$g\state" | Out-Null
        $miss = @()
        foreach ($f in $badFiles + $keepFiles) {
            $d = Split-Path -Parent $f
            while ($d -and -not (Test-Path -LiteralPath $d)) { if ($miss -notcontains $d) { $miss += $d }; $d = Split-Path -Parent $d }
        }
        $svc = New-Object -ComObject Schedule.Service
        $svc.Connect()
        $td = @()
        foreach ($t in $badTasks) {
            $d = $t.Substring(0, $t.LastIndexOf('\'))
            while ($d) {
                try { $svc.GetFolder($d) | Out-Null } catch { if ($td -notcontains $d) { $td += $d } }
                $d = $d.Substring(0, $d.LastIndexOf('\'))
            }
        }
        [pscustomobject]@{ dirs = @($miss | Sort-Object Length -Descending); taskDirs = @($td | Sort-Object Length -Descending); key = -not (Test-Path -LiteralPath $evKey) }
    } @($g)
    Copy-GuestFile -Session $session -Source $exe -Destination "$g\remedy.exe"
    foreach ($r in @($check, $ruleA, $ruleB)) { Copy-Item -LiteralPath (Join-Path $pkgRoot "plugins\$r") -Destination "$g\plugins" -ToSession $session -Recurse -Force }

    # N — 아무것도 없는 랩.
    foreach ($x in @(@('N1', $ruleA), @('N2', $ruleB))) {
        $s = Invoke-Scan $x[0] $x[1]
        Check $x[0] "아무것도 없음 — $($x[1]) 0 · 치료 계획 0건" (($s.exit -eq 0) -and ($s.threats -eq 0) -and $s.planFound -and (-not $s.ops)) ('종료 {0} · 위협 {1} · 계획 [{2}]' -f $s.exit, $s.threats, $s.ops)
    }

    # E — 판정 짝. N 의 검사가 남긴 실물 수집본에 근거 하나씩 넣는다. 자리마다 해가 없는 레코드 하나를 표지로 두고 글자로 갈아 끼운다.
    $baseFile = Join-Path $logRoot 'base.json'
    $s = Invoke-Scan 'E0-scan' $check
    Copy-Item -FromSession $session -LiteralPath "$g\out\E0-scan\artifacts.json" -Destination $baseFile -Force
    $a = [IO.File]::ReadAllText($baseFile) | ConvertFrom-Json
    foreach ($k in @('file', 'persistence', 'av_exclusion', 'registry_value', 'process')) {
        $v = @("@@$k@@") + @($a.$k | Where-Object { $_ })
        if ($a.PSObject.Properties[$k]) { $a.$k = $v } else { $a | Add-Member -NotePropertyName $k -NotePropertyValue $v }
    }
    foreach ($kv in @(@('truncated', $false), @('denied_dirs', 0), @('denied_paths', @()))) { if ($a.scope.PSObject.Properties[$kv[0]]) { $a.scope.($kv[0]) = $kv[1] } }
    $frame = $a | ConvertTo-Json -Depth 40 -Compress
    $n = 0
    foreach ($x in $pairs) {
        $n++
        $rec = @{
            file           = [ordered]@{ path = 'C:\remedy-keep-lab.txt'; size = 64; mtime = '2026-12-22T00:00:00Z'; sha256 = $zero }
            persistence    = [ordered]@{ id = '\remedylab-none'; name = 'remedylab-none'; enabled = $true; trigger = @('boot'); command = 'C:\remedy-none.exe'; args = ''; principal = 'S-1-5-18'; source = 'C:\Windows\System32\Tasks\remedylab-none' }
            av_exclusion   = [ordered]@{ kind = 'path'; value = 'C:\remedy-keep-lab'; source = 'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths' }
            registry_value = [ordered]@{ hive = 'HKU'; key = 'S-1-5-21-1-2-3-1001\Software\RemedyLab'; name = 'None'; type = 'REG_SZ'; value = 'keep' }
            process        = [ordered]@{ pid = 60001; ppid = 4; image_path = 'C:\remedy-none.exe'; cmdline = 'C:\remedy-none.exe'; cmdline_decoded = 'C:\remedy-none.exe'; args = ''; user = 'S-1-5-18'; start_time = '2026-12-22T00:00:00Z'; modules = @(); modules_denied = $false }
        }
        switch ($x.kind) {
            'file'      { $rec.file.path = $x.value[0]; $rec.file.sha256 = $x.value[1] }
            'task'      { $rec.persistence.id = $x.value[0]; $rec.persistence.name = ($x.value[0] -split '\\')[-1]; $rec.persistence.command = $x.value[1]; $rec.persistence.args = $x.value[2]; $rec.persistence.source = 'C:\Windows\System32\Tasks' + $x.value[0] }
            'mix'       { $rec.persistence.id = $x.value[0]; $rec.persistence.name = ($x.value[0] -split '\\')[-1]; $rec.persistence.command = $x.value[1]; $rec.persistence.args = $x.value[2]; $rec.persistence.source = 'C:\Windows\System32\Tasks' + $x.value[0]; $rec.av_exclusion.value = $x.value[3] }
            'exclusion' { $rec.av_exclusion.value = $x.value }
            'registry'  { $rec.registry_value.key = 'S-1-5-21-1-2-3-1001\' + $x.value[0]; $rec.registry_value.name = $x.value[1] }
            'process'   { $rec.process.image_path = $x.value; $rec.process.cmdline = $x.value; $rec.process.cmdline_decoded = $x.value }
        }
        $text = $frame
        foreach ($k in $rec.Keys) { $text = $text.Replace("`"@@$k@@`"", ($rec[$k] | ConvertTo-Json -Depth 5 -Compress)) }
        $id = 'E{0:d2}' -f $n
        $af = Join-Path $logRoot "$id.json"
        [IO.File]::WriteAllText($af, $text, $utf8)
        $evFile = Join-Path $logRoot 'pair-eval.json'
        $got = @(foreach ($ruleId in @($check, $ruleA, $ruleB)) {
                (Invoke-HostRemedy @('evaluate', '--artifacts', $af, '--plugin', (Join-Path $pkgRoot "plugins\$ruleId\plugin.yaml"), '--out', $evFile)).exit
            })
        $ok = ($got -join ' ') -eq ($x.expect -join ' ')
        $more = ''
        if ($x.kind -eq 'mix') {
            # 판정만으로는 갈리지 않는다 — 백도어 룰의 치료 계획에 백신 예외가 없어야 한다.
            $yaml = Join-Path $pkgRoot "plugins\$ruleA\plugin.yaml"
            $planFile = Join-Path $logRoot 'pair-plan.json'
            if (Test-Path -LiteralPath $planFile) { Remove-Item -LiteralPath $planFile -Force }
            Invoke-HostRemedy @('evaluate', '--artifacts', $af, '--plugin', $yaml, '--out', $evFile) | Out-Null
            Invoke-HostRemedy @('plan', '--scan', $evFile, '--plugin', $yaml, '--out', $planFile) | Out-Null
            $ops = @(if (Test-Path -LiteralPath $planFile) { ([IO.File]::ReadAllText($planFile) | ConvertFrom-Json).actions | ForEach-Object { [string]$_.op } })
            $ok = $ok -and (($ops -join ',') -eq 'persistence.disable,persistence.delete')
            $more = ' · 계획 [{0}]' -f ($ops -join ',')
        }
        Check $id ('{0} → {1}' -f $x.what, ($x.expect -join ' · ')) $ok (('탐지 {0} · 백도어 룰 {1} · 사용자 폴더 룰 {2}' -f $got[0], $got[1], $got[2]) + $more)
        if ($ok) { Remove-Item -LiteralPath $af -Force }
    }

    # 놓기 — 흔적을 모두.
    $placed = $true
    $exOk = [bool](@(Invoke-Guest { New-Layout })[-1])
    if (-not $exOk) {
        if ($env:GITHUB_ACTIONS -ne 'true') { throw '랩 VM 에서 Defender 예외를 넣지 못했다 — 백신 예외의 몫을 잴 수 없다' }
        # 일부만 들어갔으면 뺀다 — 남기면 아래 칸의 기대값과 어긋난다.
        Invoke-Guest { Remove-MpPreference -ExclusionPath ($exBad + $exKeep) -ErrorAction SilentlyContinue }
        $skipped += '백신 예외'
        Note '백신 예외의 몫은 건너뛴다 — 이 러너에서 Defender 예외를 넣지 못했다'
    }
    $was = Invoke-Guest { Get-State }
    $pids = Invoke-Guest { (Get-Pids).Values | ForEach-Object { $_ } }

    # D — 검사와 치료 계획. 도는 백도어 · 탈취기 사본은 끝내지 않고 다시 시작할 때 지운다.
    $opsA = (@(1..4 | ForEach-Object { 'persistence.disable' }) + @(1..4 | ForEach-Object { 'persistence.delete' }) + 'file.delete_on_reboot' +
        $(if ($exOk) { @('av.restore_exclusions', 'av.restore_exclusions') } else { @() })) -join ','
    $s = Invoke-Scan 'D1' $ruleA
    Check 'D1' '백도어 룰 — 검사 2 · 계획(작업 사용 안 함 · 삭제 → 재시작 때 삭제 → 백신 예외) · 프로세스를 끝내는 동작 0' (($s.exit -eq 2) -and ($s.ops -eq $opsA)) ('종료 {0} · 위협 {1} · 계획 [{2}]' -f $s.exit, $s.threats, $s.ops)
    $s = Invoke-Scan 'D2' $ruleB
    $bSet = @($s.ops -split ',')
    $okB = Test-SameSet $bSet @('registry.delete_value', 'file.quarantine_only', 'file.quarantine_only', 'file.quarantine_only', 'file.delete_on_reboot')
    $opsB = $s.ops
    Check 'D2' '사용자 폴더 룰 — 검사 2 · 계획(값 하나 · 격리 셋 · 재시작 때 삭제 하나) · 프로세스를 끝내는 동작 0' (($s.exit -eq 2) -and $okB) ('종료 {0} · 위협 {1} · 계획 [{2}]' -f $s.exit, $s.threats, $s.ops)
    $s = Invoke-Scan 'D3' $check
    Check 'D3' '탐지 룰 — 검사 2' ($s.exit -eq 2) ('종료 {0} · 위협 {1}' -f $s.exit, $s.threats)

    # 치료로 바뀌어야 할 이름.
    $chgA = @($was.PSObject.Properties.Name | Where-Object { $_ -like '작업 \Microsoft\*' })
    if ($exOk) { $chgA += @($was.PSObject.Properties.Name | Where-Object { $_ -like '예외 *' -and $_ -notlike '*remedy-keep-lab' }) }
    $chgB = @($was.PSObject.Properties.Name | Where-Object { $_ -eq '값 System' -or $_ -like '파일 *\ICM\dxgibudget.exe' -or $_ -like '파일 *\remedy-helper\index.js' -or $_ -like '파일 *\agent-context-probe\index.js' })
    $readAll = { [pscustomobject]@{ state = (Get-State); pids = @((Get-Pids).Values | ForEach-Object { $_ }); pending = @(Get-Pending); once = [string](Get-ItemProperty -LiteralPath $runOnce -Name 'remedy-verify' -ErrorAction SilentlyContinue).'remedy-verify' } }

    # A — 백도어 룰.
    $a1 = Invoke-Treat 'A1' $ruleA
    Check 'A1' '백도어 룰 — 치료 1 · 계획한 차례 그대로 모두 끝남 · 다시 시작해야 끝난다고 알림' (($a1.exit -eq 1) -and ($a1.ops -eq $opsA) -and (-not $a1.notDone) -and ($a1.failed -eq 0) -and $a1.reboot) (Format-Treat $a1)
    if (-not $a1.run) { throw '치료의 회차 번호를 얻지 못했다 — 복원할 수 없다' }
    $now = Invoke-Guest $readAll
    $chg = @(Get-Changed $was $now.state)
    $same = Test-SameSet @($pids) @($now.pids)
    Check 'A2' '치료 뒤 — 바뀐 것은 예약 작업 넷 · 백신 예외 둘뿐 · 백도어 자리 채우기는 끝나지 않고 그대로 · 삭제와 재검사가 예약됨' ((Test-SameSet $chg $chgA) -and $same -and (@($now.pending | Where-Object { $_ -like '*RuntimeBroker.exe' }).Count -eq 1) -and ($now.once -like "*$($a1.run)*")) `
        ('바뀐 이름 {0}개 [{1}] · 프로세스 {2} · 삭제 예약 {3} · 재검사 예약 {4}' -f $chg.Count, ($chg -join ' · '), $(if ($same) { '그대로' } else { '바뀜' }), @($now.pending).Count, $(if ($now.once) { '있음' } else { '없음' }))
    $a3 = Invoke-Treat 'A3' $ruleA
    Check 'A3' '재시작 전에 다시 치료해도 1 · 남은 일은 재시작 때 삭제 하나' (($a3.exit -eq 1) -and ($a3.ops -eq 'file.delete_on_reboot') -and ($a3.failed -eq 0)) (Format-Treat $a3)
    $r = Invoke-Remedy 'A4' @('restore', '--run', $a1.run, '--state-dir', "$g\state", '--yes')
    $now = Invoke-Guest $readAll
    $chg = @(Get-Changed $was $now.state)
    $lost = @([regex]::Matches($r.screen, '(?m)^\s*실패 \[e\d+\] (\S+)') | ForEach-Object { $_.Groups[1].Value })
    Check 'A4' '도는 채로 복원 3 — 못 되돌린 것은 도는 그 파일 하나 · 나머지는 치료 전과 같다 · 그 파일의 삭제 예약은 남는다(다시 시작한 뒤 복원해야 하는 까닭)' (($r.exit -eq 3) -and ($lost.Count -eq 1) -and ($lost[0] -like '*\RuntimeBroker.exe') -and ($chg.Count -eq 0) -and (@($now.pending).Count -eq 1)) `
        ('종료 {0} · 실패 [{1}] · 다른 이름 {2}개 [{3}] · 삭제 예약 {4}' -f $r.exit, ($lost -join ' · '), $chg.Count, ($chg -join ' · '), @($now.pending).Count)
    Invoke-Guest { Stop-Lab }
    $r3 = Invoke-Remedy 'A5b' @('restore', '--run', $a3.run, '--state-dir', "$g\state", '--yes')
    $r4 = Invoke-Remedy 'A5' @('restore', '--run', $a1.run, '--state-dir', "$g\state", '--yes')
    $now = Invoke-Guest $readAll
    $chg = @(Get-Changed $was $now.state)
    Invoke-Guest { Start-Lab }
    $pids = Invoke-Guest { (Get-Pids).Values | ForEach-Object { $_ } }
    Check 'A5' '프로그램이 끝난 뒤 복원 0 · 0 — 작업 정의 · 파일의 바이트 · 값 · 백신 예외가 치료 전과 같다 · 삭제 예약이 풀렸다' (($r4.exit -eq 0) -and ($r3.exit -eq 0) -and ($chg.Count -eq 0) -and (@($now.pending).Count -eq 0)) ('종료 {3} · {4} · 다른 이름 {0}개 [{1}] · 삭제 예약 {2}' -f $chg.Count, ($chg -join ' · '), @($now.pending).Count, $r3.exit, $r4.exit)
    $s = Invoke-Scan 'A6' $ruleA
    Check 'A6' '복원 뒤 다시 검사 2 · 같은 계획' (($s.exit -eq 2) -and ($s.ops -eq $opsA)) ('종료 {0} · 계획 [{1}]' -f $s.exit, $s.ops)

    # B — 사용자 폴더 룰.
    $b1 = Invoke-Treat 'B1' $ruleB
    Check 'B1' '사용자 폴더 룰 — 치료 1 · 계획한 차례 그대로 모두 끝남 · 다시 시작해야 끝난다고 알림' (($b1.exit -eq 1) -and ($b1.ops -eq $opsB) -and (-not $b1.notDone) -and ($b1.failed -eq 0) -and $b1.reboot) (Format-Treat $b1)
    $now = Invoke-Guest $readAll
    $chg = @(Get-Changed $was $now.state)
    $same = Test-SameSet @($pids) @($now.pids)
    Check 'B2' '치료 뒤 — 바뀐 것은 값 System · 탈취기 · 로더 · 가짜 패키지뿐 · 도는 사본은 끝나지 않고 삭제가 예약됨' ((Test-SameSet $chg $chgB) -and $same -and (@($now.pending | Where-Object { $_ -like '*viewer.exe' }).Count -eq 1)) `
        ('바뀐 이름 {0}개 [{1}] · 프로세스 {2} · 삭제 예약 {3}' -f $chg.Count, ($chg -join ' · '), $(if ($same) { '그대로' } else { '바뀜' }), @($now.pending).Count)
    $r = Invoke-Remedy 'B3' @('restore', '--run', $b1.run, '--state-dir', "$g\state", '--yes')
    $now = Invoke-Guest $readAll
    $chg = @(Get-Changed $was $now.state)
    $lost = @([regex]::Matches($r.screen, '(?m)^\s*실패 \[e\d+\] (\S+)') | ForEach-Object { $_.Groups[1].Value })
    Check 'B3' '도는 채로 복원 3 — 못 되돌린 것은 도는 그 사본 하나 · 나머지는 치료 전과 같다' (($r.exit -eq 3) -and ($lost.Count -eq 1) -and ($lost[0] -like '*\viewer.exe') -and ($chg.Count -eq 0)) `
        ('종료 {0} · 실패 [{1}] · 다른 이름 {2}개 [{3}]' -f $r.exit, ($lost -join ' · '), $chg.Count, ($chg -join ' · '))
    Invoke-Guest { Stop-Lab }
    $r = Invoke-Remedy 'B4' @('restore', '--run', $b1.run, '--state-dir', "$g\state", '--yes')
    $now = Invoke-Guest $readAll
    $chg = @(Get-Changed $was $now.state)
    Invoke-Guest { Start-Lab }
    $pids = Invoke-Guest { (Get-Pids).Values | ForEach-Object { $_ } }
    Check 'B4' '프로그램이 끝난 뒤 복원 0 — 파일의 바이트 · 값이 치료 전과 같다 · 삭제 예약이 풀렸다' (($r.exit -eq 0) -and ($chg.Count -eq 0) -and (@($now.pending).Count -eq 0)) ('종료 {3} · 다른 이름 {0}개 [{1}] · 삭제 예약 {2}' -f $chg.Count, ($chg -join ' · '), @($now.pending).Count, $r.exit)
    $s = Invoke-Scan 'B5' $ruleB
    Check 'B5' '복원 뒤 다시 검사 2 · 같은 계획' (($s.exit -eq 2) -and ($s.ops -eq $opsB)) ('종료 {0} · 계획 [{1}]' -f $s.exit, $s.ops)

    # Q — 악성코드가 돌지 않는 꼴. 다시 시작하지 않아도 끝난다(필수 점검 ⑥ — 치료 → 다시 검사 0 → 복원 → 같은 바이트).
    Invoke-Guest { Stop-Lab }
    $qa = Invoke-Treat 'Q1a' $ruleA
    $qb = Invoke-Treat 'Q1b' $ruleB
    $now = Invoke-Guest $readAll
    $chg = @(Get-Changed $was $now.state)
    $all = $chgA + $chgB + @($was.PSObject.Properties.Name | Where-Object { $_ -like '파일 *\RuntimeBroker.exe' -or $_ -like '파일 *\viewer.exe' })
    Check 'Q1' '돌지 않는 꼴 — 두 룰의 치료 1 · 1 · 실패 0 · 다시 시작하지 않아도 끝남 · 바뀐 것은 악성코드의 것뿐(숨김 · 시스템 속성의 파일 포함)' (($qa.exit -eq 1) -and ($qb.exit -eq 1) -and ($qa.failed -eq 0) -and ($qb.failed -eq 0) -and (-not $qa.reboot) -and (-not $qb.reboot) -and (Test-SameSet $chg $all) -and (@($now.pending).Count -eq 0)) `
        ('{0} / {1} · 바뀐 이름 {2}개(기대 {3}) · 삭제 예약 {4}' -f (Format-Treat $qa), (Format-Treat $qb), $chg.Count, $all.Count, @($now.pending).Count)
    $s1 = Invoke-Scan 'Q2a' $ruleA; $s2 = Invoke-Scan 'Q2b' $ruleB; $s3 = Invoke-Scan 'Q2c' $check
    Check 'Q2' '치료 뒤 다시 검사 — 세 룰 모두 0 · 치료 계획 0건' (($s1.exit -eq 0) -and ($s2.exit -eq 0) -and ($s3.exit -eq 0) -and (-not $s1.ops) -and (-not $s2.ops)) ('종료 {0} · {1} · {2}' -f $s1.exit, $s2.exit, $s3.exit)
    $q0 = Invoke-Remedy 'Q3' @('run', '--plugin', "$g\plugins\$ruleA\plugin.yaml", '--yes', '--out-dir', "$g\out\Q3", '--state-dir', "$g\state")
    Check 'Q3' '한 번 더 치료해도 할 일이 없다 — 0' ($q0.exit -eq 0) ('종료 {0}' -f $q0.exit)
    $ra = Invoke-Remedy 'Q4a' @('restore', '--run', $qa.run, '--state-dir', "$g\state", '--yes')
    $rb = Invoke-Remedy 'Q4b' @('restore', '--run', $qb.run, '--state-dir', "$g\state", '--yes')
    $now = Invoke-Guest $readAll
    $chg = @(Get-Changed $was $now.state)
    $mark = [string](Invoke-Guest { [string][IO.File]::GetAttributes($bdFile) })
    Check 'Q4' '복원 0 · 0 — 작업 정의 · 파일의 바이트 · 값 · 백신 예외가 치료 전과 같다' (($ra.exit -eq 0) -and ($rb.exit -eq 0) -and ($chg.Count -eq 0)) ('종료 {0} · {1} · 다른 이름 {2}개 [{3}] · 숨김 · 시스템이던 파일의 속성은 지금 {4}' -f $ra.exit, $rb.exit, $chg.Count, ($chg -join ' · '), $mark)
    Invoke-Guest { Start-Lab }
    $pids = Invoke-Guest { (Get-Pids).Values | ForEach-Object { $_ } }

    # 두 룰을 이어 치료한다 — K 와 R 의 바탕. 메뉴의 '모두 치료' 와 같은 차례다.
    $ka = Invoke-Treat 'K1a' $ruleA
    $kb = Invoke-Treat 'K1b' $ruleB
    $now = Invoke-Guest $readAll
    $chg = @(Get-Changed $was $now.state)
    Check 'K1' '두 룰을 이어 치료 1 · 1 — 정리용 작업 · 같은 폴더의 다른 파일 · 다른 값 · 다른 백신 예외는 그대로' (($ka.exit -eq 1) -and ($kb.exit -eq 1) -and (Test-SameSet $chg ($chgA + $chgB))) `
        ('종료 {0} · {1} · 바뀐 이름 {2}개(기대 {3})' -f $ka.exit, $kb.exit, $chg.Count, ($chgA.Count + $chgB.Count))

    if ($Reboot) {
        # 부팅 시각이 바뀐 것을 본 뒤에만 잰다 — 재부팅 전 기계를 재고 통과로 세지 않는다. 명령을 보낸 연결은 곧바로 닫는다(끊긴 연결에
        # 다시 붙으려고 4분을 기다리는 일이 있다).
        $bootTime = { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('s') }
        $before = Invoke-Command -Session $session -ScriptBlock $bootTime
        Invoke-Command -Session $session -ScriptBlock { & shutdown.exe /r /f /t 3 }
        Remove-PSSession $session -ErrorAction SilentlyContinue
        $until = (Get-Date).AddSeconds(420)
        $after = $before
        while ($after -eq $before) {
            if ((Get-Date) -gt $until) { throw '재부팅을 요청하고 420초를 기다렸는데 부팅 시각이 바뀌지 않았다' }
            Start-Sleep -Seconds 10
            if (-not (Test-VmAlive $addr).WinRM) { continue }
            try {
                $session = Connect-LabVmRetrying -VmAddress $addr
                $after = Invoke-Command -Session $session -ScriptBlock $bootTime -ErrorAction Stop
                if ($after -eq $before) { Remove-PSSession $session -ErrorAction SilentlyContinue }
            } catch { $after = $before }
        }
        $now = Invoke-Guest $readAll
        $chg = @(Get-Changed $was $now.state)
        $gone = $chgA + $chgB + @($was.PSObject.Properties.Name | Where-Object { $_ -like '파일 *\RuntimeBroker.exe' -or $_ -like '파일 *\viewer.exe' })
        $bad = @($gone | Where-Object { $now.state.$_ })
        Check 'R1' '재부팅 뒤 — 백도어 · 탈취기의 파일 · 작업 · 값 · 백신 예외가 하나도 없고 도는 것도 없다' (($bad.Count -eq 0) -and (@($now.pids | Where-Object { $_ }).Count -eq 0) -and (@($now.pending).Count -eq 0)) `
            ('남은 것 {0}개 [{1}] · 프로세스 {2} · 삭제 예약 {3}' -f $bad.Count, ($bad -join ' · '), @($now.pids | Where-Object { $_ }).Count, @($now.pending).Count)
        $s1 = Invoke-Scan 'R2a' $ruleA; $s2 = Invoke-Scan 'R2b' $ruleB; $s3 = Invoke-Scan 'R2c' $check
        Check 'R2' '재부팅 뒤 다시 검사 — 세 룰 모두 0 · 치료 계획 0건' (($s1.exit -eq 0) -and ($s2.exit -eq 0) -and ($s3.exit -eq 0) -and (-not $s1.ops) -and (-not $s2.ops)) ('종료 {0} · {1} · {2}' -f $s1.exit, $s2.exit, $s3.exit)
        Check 'R3' '재부팅 뒤 — 정리용 작업 · 다른 파일 · 다른 값 · 다른 백신 예외는 그대로' (Test-SameSet $chg $gone) ('바뀐 이름 {0}개(기대 {1})' -f $chg.Count, $gone.Count)
        $ra = Invoke-Remedy 'R4a' @('restore', '--run', $ka.run, '--state-dir', "$g\state", '--yes')
        $rb = Invoke-Remedy 'R4b' @('restore', '--run', $kb.run, '--state-dir', "$g\state", '--yes')
        $now = Invoke-Guest $readAll
        $chg = @(Get-Changed $was $now.state)
        Check 'R4' '재부팅 뒤 복원 0 · 0 — 파일의 바이트 · 작업 정의 · 값 · 백신 예외가 치료 전과 같다' (($ra.exit -eq 0) -and ($rb.exit -eq 0) -and ($chg.Count -eq 0)) ('종료 {0} · {1} · 다른 이름 {2}개 [{3}]' -f $ra.exit, $rb.exit, $chg.Count, ($chg -join ' · '))
    } else { $skipped += '재부팅' }
}
catch {
    Check 'E0' '하네스가 끝까지 돌았다' $false $_.Exception.Message
}
finally {
    try {
        if ($session.State -ne 'Opened') { $session = Connect-LabVmRetrying -VmAddress $addr }
        if ($placed) {
            $left = @(Invoke-Guest {
                param($g, $dirs, $taskDirs, $key)
                $l = @(Clear-Layout @($dirs) @($taskDirs) ([bool]$key))
                if (Test-Path -LiteralPath $g) { [System.IO.Directory]::Delete('\\?\' + $g, $true) }
                $l += @(Get-Leftover)
                if (Test-Path -LiteralPath $g) { $l += $g }
                $l
            } @($g, @($made.dirs), @($made.taskDirs), [bool]$made.key) | Where-Object { $_ })
            Check 'C1' '치운 뒤 남은 것 0(작업 · 파일 · 값 · 백신 예외 · 프로세스 · 삭제 예약 · 재검사 예약 · 만든 폴더와 키)' ($left.Count -eq 0) $(if ($left.Count) { $left -join ' · ' } else { '없음' })
        }
    } catch {
        Check 'C1' '치운 뒤 남은 것 0' $false ('치우지 못했다: ' + $_.Exception.Message)
    } finally { Remove-PSSession $session -ErrorAction SilentlyContinue }
    Note ("끝 {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
    Note ('판정 {0}/{1} · 실패 {2}{3}' -f $pass, $total, $fail, $(if ($skipped.Count) { ' · 건너뜀 ' + ($skipped -join ' · ') } else { '' }))
}
if ($fail -gt 0 -or $total -eq 0) { exit 1 }
exit 0
