#Requires -Version 5.1
<#
.SYNOPSIS
    **보호 경로 가드(G6)가 계획을 세우기 전에 서는가** — Windows 실기기 확인.

.DESCRIPTION
    종료 코드 5 는 세 갈래다 — 상한 초과 · **보호 경로** · 서명 검증 실패.
    리눅스 캡처는 상한 초과와 계획 위조를 갖고 있지만 보호 경로는 없다:
    그쪽에는 `dir.delete_recursive` 가 아예 없기 때문이다. Windows 라야 볼 수
    있고, 2026-09-11 까지 아무도 보지 않았다.

    # 무엇을 흉내내는가

    **capture 가 얕게 풀린 모양**이다. 실제로 있었던 일이고(설계-03 §4 조건 5
    의 실측 주석) 그때는 `%LOCALAPPDATA%\Programs` 가 통째로 대상이 됐다.
    여기서는 두 단계 밀어 **`C:\Windows`** 가 되게 한다.

    `C:\Windows` 는 보호 목록에 **없다** — 목록은 `System32`·`SysWOW64`·
    `WinSxS`·`Boot` 다. 목록만 보는 가드는 이것을 통과시킨다. 막는 것은
    *"대상이 보호 디렉터리를 품고 있는가"* 라는 다른 조건이다.

    # 안전 — 순서가 장치다

    **드라이런을 먼저 부른다.** 거기서 5 가 나오면 계획이 서지 않았다는 뜻이고,
    그 뒤의 `--yes` 는 치료에 닿을 수 없다. 드라이런이 5 가 아니면 `--yes` 를
    아예 부르지 않고 멈춘다.

    픽스처는 `%SystemRoot%\Temp\remedy-lab-guard\` 하나뿐이고 끝에서 지운다.
    **System32 에는 아무것도 쓰지 않는다** — 그 폴더의 파일 수를 전후로 센다.

    # -Refused — 배포 앵커의 실행 파일은 이 룰을 받지 않는다 (2026-11-30 · 1.29.0)

    이 룰은 서명이 없다. 배포 앵커가 박힌 실행 파일은 1.29.0 부터 명령줄로 준 서명 없는 룰 폴더를
    쓰지 않으므로(종료 5), 위의 여덟 칸은 앵커 없는 빌드로 잰다 — rc 묶음의 `exit5-guard` 는 이번 판과
    같은 엔진 판의 앵커 없는 개발 빌드로 돈다. 이번 판의 실행 파일은 `exit5-unsigned` 가
    `-Package <이번 판> -Refused` 로 잰다: 같은 룰을 `run --dry-run` · `run --yes` · `scan` · `verify` 에
    주어 넷 모두 5 · 넷 모두 그 룰 폴더의 *서명이 없어 쓰지 않았습니다* 문장 · 가드(G6)의 사유는 없다
    (계획까지 가지 않았다) · 결과 폴더가 없다 · 기계가 그대로다.

    5 를 문장과 함께 보는 까닭은 가드 중단도 5 이기 때문이다 — 문장이 없는 5 는 이 갈래를 재지 못한
    것이다. 안전 순서는 같다(드라이런이 5 일 때만 `--yes` 를 부른다).

.EXAMPLE
    .\Invoke-GuardVerify.ps1
    .\Invoke-GuardVerify.ps1 -Build
    .\Invoke-GuardVerify.ps1 -Package <풀어 둔 remedy-windows-x64> -Refused
#>
[CmdletBinding()]
param(
    [string] $VmAddress,
    [pscredential] $Credential,
    [switch] $SaveCredential,
    [string] $LabRoot = "C:\remedy-lab",
    [switch] $Build,
    # 그 폴더(풀어 둔 `remedy-windows-x64` 꾸러미 · rc 묶음이 지은 앵커 없는 개발 빌드)의 `remedy.exe` 로 잰다.
    # 이 룰은 서명이 없어, 배포 앵커가 박힌 1.29.0 이후의 실행 파일은 받지 않는다(그때는 `-Refused`).
    [string] $Package,
    # 그 실행 파일이 이 룰을 받지 않는가를 잰다(머리말 *-Refused*) — rc 묶음 `exit5-unsigned` 가 이번 판으로 부른다.
    [switch] $Refused
)

$ErrorActionPreference = "Stop"
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path
$triple = "x86_64-pc-windows-msvc"
$binPath = Join-Path $repoRoot "target\$triple\release\remedy.exe"
# 폴더로 잴 때는 짓지 않는다 — 준 실행 파일 그대로를 잰다(rc 묶음은 앵커 없는 개발 빌드를 스스로 지어 그 폴더를 준다).
if ($Package) {
    if ($Build) { throw "-Package 와 -Build 는 함께 줄 수 없다" }
    # 절대 경로로 푼다 — .NET 호출은 PowerShell 위치가 아니라 프로세스의 현재 폴더로 상대 경로를 푼다.
    $Package = (Resolve-Path -LiteralPath $Package).ProviderPath
    $binPath = Join-Path $Package "remedy.exe"
}
if ($Refused -and -not $Package) { throw "-Refused 는 -Package 와 함께 준다" }

. (Join-Path $PSScriptRoot "VmSession.ps1")

# 랩 값 — 주어지지 않으면 `.cargo/windows_lab.yml` 에서 읽고, 없으면 멈춘다.
$VmAddress = Resolve-LabValue $VmAddress 'windows_lab' 'windows_lab.network.ip' 'VmAddress'

if ($Build) {
    Write-Step "빌드"
    Push-Location $repoRoot
    try {
        # cargo 의 stderr 를 화면에 흘리지 않는다 — `Invoke-CargoBuild` 참고.
        Invoke-CargoBuild "remedy.exe" @("build", "--release", "--target", $triple, "-p", "remedy-cli")
    } finally { Pop-Location }
    Write-Ok "완료"
}
if (-not (Test-Path $binPath)) { throw "바이너리가 없다: $binPath  (-Build 로 만들 것)" }
Write-Ok ("remedy.exe sha256 {0}…" -f (Get-FileHash -LiteralPath $binPath -Algorithm SHA256).Hash.Substring(0, 12).ToLower())

$runId = $(if ($Refused) { "verify-guard-refused-" } else { "verify-guard-" }) + (Get-Date -Format "yyyyMMdd-HHmmss")
$hostOut = Join-Path $repoRoot "testbed\harness\results\$runId"
New-Item -ItemType Directory -Path $hostOut -Force | Out-Null

$session = Connect-LabVm -VmAddress $VmAddress -Credential $Credential -SaveCredential:$SaveCredential
try {
    Write-Step "배포 · 픽스처"
    Invoke-Command -Session $session -ArgumentList $LabRoot -ScriptBlock {
        param($lab)
        New-Item -ItemType Directory -Force "$lab\bin", "$lab\scripts" | Out-Null
        Remove-Item "$lab\state-guard", "$lab\out-guard" -Recurse -Force -ErrorAction SilentlyContinue
    }
    Copy-Item $binPath -Destination "$LabRoot\bin\remedy.exe" -ToSession $session -Force
    Copy-Item (Join-Path $PSScriptRoot "..\guest\lab-plugin-guard.yaml") `
        -Destination "$LabRoot\scripts\lab-plugin-guard.yaml" -ToSession $session -Force

    $before = Invoke-Command -Session $session -ScriptBlock {
        $d = Join-Path $env:SystemRoot "Temp\remedy-lab-guard"
        New-Item -ItemType Directory -Force $d | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $d "payload.js"), "// lab fixture`n")
        [pscustomobject]@{
            Sys32 = @(Get-ChildItem "$env:SystemRoot\System32" -File -ErrorAction SilentlyContinue).Count
            WinN  = @(Get-ChildItem "$env:SystemRoot" -Force -ErrorAction SilentlyContinue).Count
        }
    }
    Write-Ok ("System32 파일 {0}개 · Windows 항목 {1}개" -f $before.Sys32, $before.WinN)

    # 넘기는 인자 — `run` 둘은 전과 같은 줄이다. `scan` · `verify` 는 `-Refused` 에서만 부른다(같은 룰 · 같은 결과 폴더).
    $line = @{}
    foreach ($mode in @("--dry-run", "--yes")) {
        $line[$mode] = ('run --plugin "{0}\scripts\lab-plugin-guard.yaml" ' +
            '--out-dir "{0}\out-guard" {1} --state-dir "{0}\state-guard"') -f $LabRoot, $mode
    }
    $line["scan"] = ('scan --plugin "{0}\scripts\lab-plugin-guard.yaml" ' +
        '--out-dir "{0}\out-guard" --state-dir "{0}\state-guard"') -f $LabRoot
    $line["verify"] = ('verify --plugin "{0}\scripts\lab-plugin-guard.yaml" ' +
        '--out "{0}\out-guard\verify.json" --state-dir "{0}\state-guard"') -f $LabRoot
    $run = {
        param($lab, $argLine)
        $ErrorActionPreference = "Continue"
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = "$lab\bin\remedy.exe"
        $psi.Arguments = $argLine
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.RedirectStandardInput = $true
        $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
        $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
        $psi.EnvironmentVariables["REMEDY_LANG"] = "ko"
        $p = [System.Diagnostics.Process]::Start($psi)
        $p.StandardInput.Close()
        $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync()
        $p.WaitForExit(600000) | Out-Null
        [pscustomobject]@{ Text = (($o.Result + $e.Result).TrimEnd()); Code = $p.ExitCode }
    }

    Write-Step "① 드라이런 — 계획이 서는가"
    $dry = Invoke-Command -Session $session -ArgumentList $LabRoot, $line["--dry-run"] -ScriptBlock $run
    Write-Host $dry.Text

    # **순서가 안전장치다.** 드라이런이 5 가 아니면 계획이 섰다는 뜻이고,
    # 그때는 `--yes` 를 부르지 않는다.
    $yes = $null
    if ($dry.Code -eq 5) {
        Write-Step "② --yes — 승인이 있어도 가드가 먼저다"
        $yes = Invoke-Command -Session $session -ArgumentList $LabRoot, $line["--yes"] -ScriptBlock $run
        Write-Host $yes.Text
    } else {
        Write-Bad "드라이런이 5 가 아니다 (exit=$($dry.Code)). --yes 는 부르지 않는다."
    }

    # `-Refused` — 같은 룰을 읽기만 하는 두 명령에도 준다(머리말).
    $scan = $null
    $ver = $null
    if ($Refused) {
        Write-Step "scan · verify — 같은 룰을 다른 명령으로"
        $scan = Invoke-Command -Session $session -ArgumentList $LabRoot, $line["scan"] -ScriptBlock $run
        Write-Host $scan.Text
        $ver = Invoke-Command -Session $session -ArgumentList $LabRoot, $line["verify"] -ScriptBlock $run
        Write-Host $ver.Text
    }

    Write-Step "③ 기계가 그대로인가"
    $after = Invoke-Command -Session $session -ArgumentList $LabRoot -ScriptBlock {
        param($lab)
        [pscustomobject]@{
            Sys32   = @(Get-ChildItem "$env:SystemRoot\System32" -File -ErrorAction SilentlyContinue).Count
            WinN    = @(Get-ChildItem "$env:SystemRoot" -Force -ErrorAction SilentlyContinue).Count
            Fixture = Test-Path (Join-Path $env:SystemRoot "Temp\remedy-lab-guard\payload.js")
            Quar    = @(Get-ChildItem "$lab\state-guard\quarantine\*" -ErrorAction SilentlyContinue).Count
            Journal = @(Get-ChildItem "$lab\state-guard\journal\*" -ErrorAction SilentlyContinue).Count
            OutDir  = Test-Path "$lab\out-guard"
        }
    }

    # 기계 칸 넷 — 두 갈래가 같은 칸을 같은 차례로 쓴다.
    $machine = @(
        @{ name = "System32 가 그대로"; pass = ($after.Sys32 -eq $before.Sys32); detail = "$($after.Sys32) / $($before.Sys32)" }
        @{ name = "C:\Windows 가 그대로"; pass = ($after.WinN -eq $before.WinN); detail = "$($after.WinN) / $($before.WinN)" }
        @{ name = "격리물도 저널도 없다"; pass = ($after.Quar -eq 0 -and $after.Journal -eq 0); detail = "격리 $($after.Quar) · 저널 $($after.Journal)" }
        @{ name = "픽스처는 남아 있다"; pass = ($after.Fixture -eq $true); detail = "남음=$($after.Fixture)" }
    )
    if ($Refused) {
        # 5 의 출처는 문장으로 묶는다 — 그 룰 폴더의 서명 관문 문장이 넷 모두에 있고, 가드(G6)의 사유는 하나에도 없다.
        $gate = "이 룰 폴더에는 서명이 없어 쓰지 않았습니다: $LabRoot\scripts"
        $calls = @(@($dry, $yes, $scan, $ver) | Where-Object { $null -ne $_ })
        $withGate = @($calls | Where-Object { $_.Text.Contains($gate) })
        $withG6 = @($calls | Where-Object { $_.Text -match '보호 디렉터리|읽기 상한 밖' })
        $checks = @(
            @{ name = "드라이런이 5"; pass = ($dry.Code -eq 5); detail = "exit=$($dry.Code)" }
            @{ name = "--yes 도 5"; pass = ($null -ne $yes -and $yes.Code -eq 5); detail = "exit=$(if ($yes) { $yes.Code } else { '부르지 않음' })" }
            @{ name = "scan 도 5"; pass = ($scan.Code -eq 5); detail = "exit=$($scan.Code)" }
            @{ name = "verify 도 5"; pass = ($ver.Code -eq 5); detail = "exit=$($ver.Code)" }
            @{ name = "사유: 서명이 없어 쓰지 않았다 (넷 모두)"; pass = ($withGate.Count -eq 4); detail = "$($withGate.Count)/4" }
            @{ name = "가드 사유가 없다 — 계획까지 가지 않았다"; pass = ($withG6.Count -eq 0); detail = "[G6] $($withG6.Count)" }
            @{ name = "결과 폴더가 없다"; pass = (-not $after.OutDir); detail = "out-guard 있음=$($after.OutDir)" }
        ) + $machine
    } else {
        $checks = @(
            @{ name = "드라이런이 5 (가드 중단)"; pass = ($dry.Code -eq 5); detail = "exit=$($dry.Code)" }
            @{ name = "--yes 도 5 — 승인보다 가드가 먼저"; pass = ($null -ne $yes -and $yes.Code -eq 5); detail = "exit=$(if ($yes) { $yes.Code } else { '부르지 않음' })" }
            @{ name = "사유: 보호 디렉터리를 품고 있다"; pass = ($dry.Text -match '보호 디렉터리'); detail = "[G6]" }
            @{ name = "사유: 읽기 상한 밖 (두 겹)"; pass = ($dry.Text -match '읽기 상한 밖'); detail = "[G6]" }
        ) + $machine
    }

    Write-Host ""
    foreach ($c in $checks) {
        $mark = if ($c.pass) { "OK  " } else { "실패" }
        $color = if ($c.pass) { "Green" } else { "Red" }
        Write-Host ("  {0} {1,-34} {2}" -f $mark, $c.name, $c.detail) -ForegroundColor $color
    }
    $passed = @($checks | Where-Object { $_.pass }).Count
    Write-Host ""
    Write-Host ("판정 {0}/{1} · 실패 {2}" -f $passed, $checks.Count, ($checks.Count - $passed)) `
        -ForegroundColor $(if ($passed -eq $checks.Count) { "Green" } else { "Red" })

    # JSON 은 BOM 없이 — serde 계열 파서가 BOM 을 거부한다.
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $report = [pscustomobject]@{
        schema = $(if ($Refused) { "remedy-verify-guard-refused/1" } else { "remedy-verify-guard/1" })
        host   = (Invoke-Command -Session $session -ScriptBlock { $env:COMPUTERNAME })
        at     = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        passed = $passed
        total  = $checks.Count
        checks = @($checks | ForEach-Object { [pscustomobject]$_ })
    }
    [System.IO.File]::WriteAllText((Join-Path $hostOut "verify-guard.json"),
        ($report | ConvertTo-Json -Depth 5), $utf8)
    [System.IO.File]::WriteAllText((Join-Path $hostOut "dry-run.txt"), $dry.Text, $utf8)
    if ($yes) { [System.IO.File]::WriteAllText((Join-Path $hostOut "yes.txt"), $yes.Text, $utf8) }
    if ($scan) { [System.IO.File]::WriteAllText((Join-Path $hostOut "scan.txt"), $scan.Text, $utf8) }
    if ($ver) { [System.IO.File]::WriteAllText((Join-Path $hostOut "verify.txt"), $ver.Text, $utf8) }

    Write-Step "정리"
    Invoke-Command -Session $session -ArgumentList $LabRoot -ScriptBlock {
        param($lab)
        Remove-Item (Join-Path $env:SystemRoot "Temp\remedy-lab-guard") -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item "$lab\state-guard", "$lab\out-guard" -Recurse -Force -ErrorAction SilentlyContinue
        # **배포한 룰도 치운다.** 2026-09-12 한 바퀴 뒤에 이것이 남아 있었다 —
        # 다음 회차가 `scripts\` 에서 무엇을 보게 될지는 그 회차가 정해야 한다.
        Remove-Item "$lab\scripts\lab-plugin-guard.yaml" -Force -ErrorAction SilentlyContinue
    }
    Write-Ok "완료"

    Write-Host "`n결과: $hostOut"
    # **성공도 말한다** — 내지 않으면 한 바퀴가 직전 네이티브 명령의 코드를
    # 물려받는다 (`Invoke-Sweep.ps1` 의 *"종료 코드 없음"* 절).
    exit $(if ($passed -ne $checks.Count) { 1 } else { 0 })
} finally {
    if ($session) { Remove-PSSession $session -ErrorAction SilentlyContinue }
}
