#Requires -Version 5.1
<#
.SYNOPSIS
    긴급 출시의 출시 전 필수 점검 — Windows 몫(docs/긴급-대응.md).

.DESCRIPTION
    태그의 배포 잡이 올린 **초안을 내려받아 푼** Windows 꾸러미(공개할 그 파일)를 차례로 잰다:

      1  정식 파일 — 엔진 · 동반 프로그램의 버전, 꾸러미에 든 룰 전부의 서명(`plugin verify`), 동반 프로그램이 판정
         기준을 알아보는가(`url` · `image` · `container` 도움말의 기준 줄), 실행 파일 둘의 코드서명(유효 · Authenticode ·
         주체가 배포 워크플로의 `CODESIGN_SUBJECT` · 타임스탬프 — `VmSession.ps1` 의 `Get-CodeSignLine`). `-Prev` 를
         주면 **실행 파일 둘이 지난 공개본과 같은 바이트인가**도 본다 — 룰만 바뀐 출시는 지난 공개본의 서명된 실행
         파일을 그대로 싣는다(`.github/workflows/release.yml`). 엔진 버전이 같은데 다르면 실패다. **꾸러미의 룰 폴더 =
         기대 목록(`-RuleDirs`) = 서명을 확인한 폴더**인가(이름 집합 — `VmSession.ps1` 의 `Get-RuleDirsLine`)와, 따로 센
         서명 확인 수가 기대 목록의 줄 수와 같은가를 함께 본다. 서명 없는 룰을 받지 않는지는 2 의 음성 칸이 잰다
      2  시연 게이트(`Invoke-DemoVerify.ps1 -Bin`) — 그 꾸러미의 remedy.exe 를 랩의 시연 폴더에 세우고 잰다. 그 실행 파일의
         엔진이 1.29.0 이상이면(명령줄 룰의 서명 관문) 1~8단계는 그 꾸러미의 서명된 evilai 룰로 서고, 9 · 10단계(testbed 의
         서명 없는 시연 룰) 대신 '서명 없는 룰을 받지 않는다' 음성 칸 하나를 잰다 — 두 장은 엔진 출시의 rc 묶음이 잰다
      3  메뉴 하네스(`Invoke-MenuVerify.ps1 -Package -Prepare -ReinfectOnly`) — 그 꾸러미로 메뉴 흐름 전부
      4  랩 되돌리기(`Reset-Vm.ps1`)

    `-Runner` 면 GitHub 호스팅 Windows 러너가 자기 자신을 랩으로 쓴다(2026-11-22 · `.github/workflows/checks.yml` — 먼저
    `Initialize-RunnerLab.ps1`). 되돌릴 스냅숏이 없으므로 2 는 시연 기계를 되돌리지 않고 세운 뒤(`New-DemoMachine.ps1 -NoRevert`)
    준비 없이 재고(`Invoke-DemoVerify.ps1 -NoPrepare`), 4 는 건너뛴다(잡이 끝나면 러너를 버린다). 러너는 랩과 다르다(Windows
    Server · Defender 실시간 감시 꺼짐) — 그 차이는 24시간 안의 미룬 검증(랩 rc 묶음)이 잰다.

    2 를 3 보다 먼저 돌리는 까닭: `-ReinfectOnly` 는 배포를 건너뛰어 시연 폴더의 실행 파일을 앞 회차의 것으로 둔다
    (`Invoke-MenuVerify.ps1` 의 `-Package` 설명). 리눅스 컨테이너 점검과 **나란히 돌리지 않는다** — 랩 되돌리기와
    컨테이너 묶음이 겹치면 메모리가 모자랐다.

    단계마다 기록과 summary.txt 를 남긴다. 단계의 판정은 그 기록에서 한다 — 정식 파일은 버전 둘 · 모든
    `verify exit=0` · 기준 도움말 셋, 시연과 메뉴는 마지막 `판정 N/N · 실패 0`, 되돌리기는 `복원 완료`.
    종료 코드: 0 = 넷 모두 통과 · 1 = 하나라도 실패(summary.txt 의 끝 줄이 이름을 적는다).

.PARAMETER Package
    내려받아 푼 `remedy-windows-x64` 폴더.

.PARAMETER LogDir
    기록을 남길 폴더(회차마다 새 폴더).

.PARAMETER Prev
    지난 공개본을 내려받아 푼 `remedy-windows-x64` 폴더 — 룰만 바뀐 출시의 배포 잡이 실행 파일을 받은 그 공개본이다
    (잡 기록의 '지난 공개본 … 의 실행 파일을 받았다' · 평소에는 지금 Latest). 주지 않으면 실행 파일 대조를 건너뛰고
    그렇게 적는다. 실행 파일을 다시 짓는 옛 워크플로(2026-11-21 전의 커밋 · 그 커밋에서 낸 긴급 가지)의 출시에는 주지
    않는다 — Windows 실행 파일은 다시 지으면 빌드 칸이 달라 같은 바이트가 아니다.

.PARAMETER RuleDirs
    기대 룰 폴더 목록 — 그 태그 트리에서 Windows 를 보는 룰 id 를 한 줄씩(`bash ci/batch.sh rule-dirs <태그> windows` 의
    출력 · 배포 잡의 `cargo xtask threats --dirs windows` 와 같은 고르기). 1 이 꾸러미의 룰 폴더 · 서명을 확인한 폴더와
    견준다.

.EXAMPLE
    .\testbed\harness\host\Invoke-EmergencyChecks.ps1 -Package D:\dl\x\remedy-windows-x64 -Prev D:\dl\prev\remedy-windows-x64 -RuleDirs D:\dl\rule-dirs-windows.txt -LogDir D:\dl\emergency-win
#>
param(
    [Parameter(Mandatory = $true)][string] $Package,
    [Parameter(Mandatory = $true)][string] $LogDir,
    [Parameter(Mandatory = $true)][string] $RuleDirs,
    [string] $Prev,
    # GitHub 호스팅 Windows 러너가 자기 자신을 랩으로 쓴다(머리말). 호스팅 러너가 아니면 멈춘다.
    [switch] $Runner
)
$ErrorActionPreference = 'Continue'
$h = $PSScriptRoot
. (Join-Path $h 'VmSession.ps1')
if ($Runner) { Assert-HostedRunner }
$subject = Get-CodeSignSubject
$repo = (Resolve-Path (Join-Path $h '..\..\..')).Path
$exe = Join-Path $Package 'remedy.exe'
$net = Join-Path $Package 'remedy-net\remedy-net.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw "remedy.exe 가 없다: $exe" }
if (-not (Test-Path -LiteralPath $RuleDirs)) { throw "기대 룰 폴더 목록이 없다: $RuleDirs — bash ci/batch.sh rule-dirs <태그> windows" }
# 목록은 저장소 뿌리로 옮긴 뒤(Set-Location $repo) 읽는다 — 상대 경로를 부른 자리 기준의 절대 경로로 둔다(param 이름 그대로).
$RuleDirs = (Resolve-Path -LiteralPath $RuleDirs).ProviderPath
# 지난 공개본의 실행 파일 둘 — `-Prev` 를 줬을 때만. 이름을 param 과 겹치지 않게 둔다(PowerShell 변수는 대소문자를 안 가린다).
$oldExe = $null
$oldNet = $null
if ($Prev) {
    $oldExe = Join-Path $Prev 'remedy.exe'
    $oldNet = Join-Path $Prev 'remedy-net\remedy-net.exe'
    foreach ($p in @($oldExe, $oldNet)) { if (-not (Test-Path -LiteralPath $p)) { throw "-Prev 에 실행 파일이 없다: $p" } }
}
New-Item -ItemType Directory -Force $LogDir | Out-Null
$summary = Join-Path $LogDir 'summary.txt'
function Note([string] $line) { $line; [IO.File]::AppendAllText($summary, $line + "`r`n") }
$script:failed = @()
# 단계를 돌리고 그 기록으로 판정한다 — `$judge` 는 기록의 줄들을 받아 (통과 여부, 요약)을 돌려준다.
function Step([string] $name, [scriptblock] $body, [scriptblock] $judge) {
    $t0 = Get-Date
    $log = Join-Path $LogDir "$name.log"
    try { & $body *>&1 | ForEach-Object { "$_" } | Out-File -FilePath $log -Encoding utf8 }
    catch { "THROWN: $($_.Exception.Message)" | Out-File -FilePath $log -Append -Encoding utf8 }
    $lines = @(Get-Content -LiteralPath $log -Encoding UTF8)
    $ok, $what = & $judge $lines
    if ($lines -match '^THROWN:') { $ok = $false; $what = "$what · 예외" }
    if (-not $ok) { $script:failed += $name }
    Note ("{0}  {1}  {2}초  {3}  {4}" -f $name, $(if ($ok) { '통과' } else { '실패' }),
        [int]((Get-Date) - $t0).TotalSeconds, (Get-Date -Format 'HH:mm:ss'), $what)
}
# 하네스의 마지막 판정 줄 `판정 N/N · 실패 0` 이 있어야 통과다.
$verdictLine = {
    param($lines)
    $v = $lines | Where-Object { $_ -match '판정 (\d+)/(\d+) · 실패 (\d+)' } | Select-Object -Last 1
    $ok = [bool]($v -and $v -match '판정 (\d+)/(\d+) · 실패 0' -and $Matches[1] -eq $Matches[2])
    # 값 둘을 **따로** 내보낸다 — 배열 하나로 감싸면 `$ok, $what = …` 의 $ok 가 배열 통째를 받아 늘 참이 된다.
    $ok
    $(if ($v) { $v.Trim() } else { '판정 줄 없음' })
}
Set-Location $repo
Note ("시작 {0}  꾸러미={1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Package)
Step 'package' {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    $env:REMEDY_LANG = 'en'
    foreach ($p in @($exe, $net)) {
        # 출력을 다 받은 뒤 첫 줄을 고른다 — `| Select-Object -First 1` 은 파이프를 일찍 닫아 5.1 이 프로세스를 끊고
        # 종료 코드가 -1 로 남는다(remedy.exe --version 은 두 줄이라 8번 중 7번)
        $out = @(& $p --version 2>&1)
        $code = $LASTEXITCODE
        '{0} -> {1} (exit={2})' -f (Split-Path $p -Leaf), "$($out | Select-Object -First 1)", $code
    }
    $okDirs = @()
    foreach ($d in Get-ChildItem -LiteralPath (Join-Path $Package 'plugins') -Directory) {
        $null = & $exe plugin verify --dir $d.FullName 2>&1
        $vcode = $LASTEXITCODE
        '{0} verify exit={1}' -f $d.Name, $vcode
        if ($vcode -eq 0) { $okDirs += $d.Name }
    }
    Get-RuleDirsLine -Plugins (Join-Path $Package 'plugins') -Expect $RuleDirs -Verified $okDirs
    foreach ($c in @('url', 'image', 'container')) {
        $out = & $net $c --help 2>&1
        $rc = $LASTEXITCODE
        $out | ForEach-Object { "$_" } | Where-Object { $_ -like 'Criteria:*' }
        '{0} help exit={1}' -f $c, $rc
    }
    # 지난 공개본과 같은 바이트인가 — 바이트를 먼저 견준다(리눅스 스크립트와 같은 판정). 둘 다 같으면 통과. 다르면 두
    # 버전 줄을 다 읽었고 엔진 버전이 다를 때만 견주지 않고 적는다 — 버전 줄이 같거나 읽지 못했으면 실패다. 버전 줄은
    # 위의 `--version` 과 같은 언어(en)로 받는다.
    if ($oldExe) {
        $same = 0
        foreach ($pair in @(@($exe, $oldExe), @($net, $oldNet))) {
            $a = (Get-FileHash -Algorithm SHA256 -LiteralPath $pair[0]).Hash
            $b = (Get-FileHash -Algorithm SHA256 -LiteralPath $pair[1]).Hash
            if ($a -eq $b) { $same++ }
        }
        $newLine = "$(@(& $exe --version 2>&1) | Select-Object -First 1)"
        $oldLine = "$(@(& $oldExe --version 2>&1) | Select-Object -First 1)"
        if ($same -eq 2) { 'prevbytes=same 2/2' }
        elseif ($newLine -and $oldLine -and $newLine -ne $oldLine) {
            'prevbytes=skip engine version differs: {0} -> {1}' -f $oldLine, $newLine
        } else { 'prevbytes=differ {0}/2 ({1} -> {2})' -f $same, $oldLine, $newLine }
    } else { 'prevbytes=none' }
    Remove-Item Env:REMEDY_LANG -ErrorAction SilentlyContinue
    foreach ($p in @($exe, $net)) { Get-CodeSignLine -Path $p -Subject $subject }
} {
    param($lines)
    $verify = @($lines | Where-Object { $_ -match ' verify exit=' })
    $good = @($verify | Where-Object { $_ -match ' verify exit=0$' })
    $help = @($lines | Where-Object { $_ -match ' help exit=' })
    $helpGood = @($help | Where-Object { $_ -match ' help exit=0$' })
    $ver = @($lines | Where-Object { $_ -match '\(exit=0\)$' })
    $codesign = @($lines | Where-Object { $_ -match ' codesign=ok ' })
    # 지난 공개본 대조 — 그 덩이가 낸 줄 하나로 판정한다(줄이 없으면 그 덩이가 돌지 않은 것이라 실패).
    $prev = @($lines | Where-Object { $_ -match '^prevbytes=' }) | Select-Object -Last 1
    $prevOk = [bool]($prev -and $prev -match '^prevbytes=(same|skip|none)')
    $prevWhat = if (-not $prev) { '지난 공개본 대조 줄 없음' }
                elseif ($prev -match '^prevbytes=same') { '지난 공개본과 같은 바이트 2/2' }
                elseif ($prev -match '^prevbytes=skip') { '엔진 버전이 지난 공개본과 달라 견주지 않음' }
                elseif ($prev -match '^prevbytes=none') { '지난 공개본 대조 없음(-Prev 를 주지 않았다)' }
                else { '지난 공개본과 다른 바이트 — ' + ($prev -replace '^prevbytes=differ ', '') }
    # 룰 폴더 — 함수가 낸 이름 집합 대조(ruledirs=same)와, 따로 센 서명 확인 수 = 기대 목록의 줄 수를 함께 요구한다(함수가
    # 늘 '같다' 를 내는 퇴행이 와도 폴더가 빠지면 수에서 걸린다).
    $dirsLine = @($lines | Where-Object { $_ -match '^ruledirs=' }) | Select-Object -Last 1
    $expectN = @(Get-Content -LiteralPath $RuleDirs -Encoding UTF8 | Where-Object { $_.Trim() }).Count
    $dirsOk = [bool]($dirsLine -and $dirsLine -match '^ruledirs=same ' -and $good.Count -eq $expectN -and $expectN -gt 0)
    $dirsWhat = if ($dirsLine) { '룰 폴더 ' + ($dirsLine -replace '^ruledirs=\w+ ', '') } else { '룰 폴더 대조 줄 없음' }
    $ok = ($verify.Count -gt 0) -and ($good.Count -eq $verify.Count) -and ($help.Count -eq 3) -and
          ($helpGood.Count -eq 3) -and ($ver.Count -eq 2) -and ($codesign.Count -eq 2) -and $prevOk -and $dirsOk
    $ok
    '버전 {0}/2 · 룰 서명 {1}/{2} · 판정 기준 도움말 {3}/3 · 코드서명 {4}/2 · {5} · {6}' -f $ver.Count, $good.Count, $verify.Count,
        $helpGood.Count, $codesign.Count, $prevWhat, $dirsWhat
}
if ($Runner) {
    # 러너 — 되돌리지 않고 시연 기계를 세운 뒤 준비 없이 잰다(아침 실험의 조각 그대로 · 75/75). 판정은 마지막 '판정' 줄이다.
    # 준비 없이 재는 쪽에도 `-Bin` 을 준다 — 그 실행 파일의 판으로 9 · 10단계의 갈래를 정한다(머리말 2).
    Step 'demo' {
        & (Join-Path $h 'New-DemoMachine.ps1') -Bin $exe -NoRevert
        & (Join-Path $h 'Invoke-DemoVerify.ps1') -NoPrepare -Bin $exe
    } $verdictLine
} else {
    Step 'demo' { & (Join-Path $h 'Invoke-DemoVerify.ps1') -Bin $exe } $verdictLine
}
Step 'menu' { & (Join-Path $h 'Invoke-MenuVerify.ps1') -Package $Package -Prepare -ReinfectOnly } $verdictLine
# 메뉴의 고르는 화면이 80칸 × 24줄에서 방향키 화면인가(Invoke-MenuKeysVerify.ps1 · 목표 remedy_첫인상 F1). 1.29.1 까지의
# 엔진은 창보다 넓은 룰 줄이 하나라도 있으면 줄 입력으로 떨어진다(2026-12-02 고침) — 룰만 바뀐 출시는 지금 Latest 의 실행
# 파일을 실어, 그 엔진이 고치기 전이면 재지 않고 그렇게 적는다. 리눅스 짝은 emergency-checks.sh 의 '2 메뉴 방향키' 다.
$menuKeysSince = [version]'1.29.2'
$menuKeysVer = $null
# PS 5.1 의 Stop 은 네이티브 호출의 stderr 한 줄을 `2>` 로 받아도 멈출 수 있다 — 이 호출만 Continue 로 감싼다.
$eapKeep = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try { $versionLines = @(& $exe --version 2>$null) } finally { $ErrorActionPreference = $eapKeep }
if ($versionLines.Count -gt 0 -and "$($versionLines[0])" -match '(\d+\.\d+\.\d+)') { $menuKeysVer = [version]$Matches[1] }
$sumLine = {
    param($lines)
    $v = $lines | Where-Object { $_ -match '── 합: (\d+) / (\d+) ──' } | Select-Object -Last 1
    $ok = [bool]($v -and $v -match '합: (\d+) / (\d+)' -and $Matches[1] -eq $Matches[2])
    $ok
    $(if ($v) { $v.Trim() } else { '합 줄 없음' })
}
if ($null -eq $menuKeysVer) {
    Step 'menu-keys' { 'THROWN: 실행 파일의 버전 줄을 읽지 못했다' } $sumLine
} elseif ($menuKeysVer -lt $menuKeysSince) {
    Note ("menu-keys  건너뜀  0초  {0}  엔진 {1} 은 고치기 전({2} 아래) — 재지 않는다" -f (Get-Date -Format 'HH:mm:ss'), $menuKeysVer, $menuKeysSince)
} else {
    Step 'menu-keys' { & (Join-Path $h 'Invoke-MenuKeysVerify.ps1') -Package $Package -Out (Join-Path $LogDir 'menu-keys') } $sumLine
}
if ($Runner) {
    Note ("reset  건너뜀  0초  {0}  러너 — 잡이 끝나면 러너를 버린다" -f (Get-Date -Format 'HH:mm:ss'))
} else {
    Step 'reset' { & (Join-Path $h 'Reset-Vm.ps1') } {
        param($lines)
        $ok = [bool]($lines -match '복원 완료')
        $ok
        $(if ($ok) { '복원 완료' } else { '복원 완료 줄 없음' })
    }
}
Note ("끝 {0} · {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'),
    $(if ($script:failed.Count -eq 0) { '모두 통과' } else { '실패: ' + ($script:failed -join ', ') }))
if ($script:failed.Count -eq 0) { exit 0 } else { exit 1 }
