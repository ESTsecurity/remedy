<#
.SYNOPSIS
    작업 메뉴를 **진짜 콘솔에서 번호를 눌러** 작업 열여섯을 끝까지 돌린다
    (목표 remedy_cli 기준 6).

.DESCRIPTION
    메뉴는 세 가지가 함께여야 열린다.

      1. **인자가 없다** — `main` 의 `None` 갈래
      2. **`stdin` 이 터미널이다** — 불변식 I7
      3. **내놓을 것이 있다** — 검증을 통과한 꾸러미, 되돌릴 회차, 후보 파일

    셋 가운데 2·3 이 저장소의 다른 하네스에서 한 번도 함께 선 적이 없다.
    콘솔 캡처는 `stdin` 을 닫고 부르고(2 가 거짓), 시연 게이트의 데모 폴더는
    탐색 두 자리 어느 쪽도 아니다(3 이 거짓). **그래서 메뉴 화면은 저장소
    어디에서도 측정되지 않았다.**

    여기서 그 조립을 만든다 — 임시 키쌍 -> 그 공개키를 박은 빌드 -> 서명된
    꾸러미 -> 게스트의 진짜 콘솔. 그다음 `guest\Verify-Menu.ps1` 이 번호를
    눌러 **탐지 · 치료 · 신고 · 복원 · 탐지+치료** 를 끝까지 돌린다.

    # 공유 릴리스 산출물을 앵커로 오염시키지 않는다

    다른 하네스가 전부 `target\<triple>\release\remedy.exe` 를 배포한다. 앵커가
    박힌 채로 남으면 **시연 1단계의 "사용법 다섯 줄" 이 메뉴로 바뀌고** 아무도
    이유를 모른다. 그래서 백업 -> 앵커 빌드 -> 그 빌드를 감싼 `finally` 에서 곧바로
    복구하고(빌드가 실패해도), 그것이 실패하면 끝의 `finally` 가 한 번 더 해 보고 못 하면
    백업을 남긴다 (`VmSession.ps1` 의 `Restore-SharedBin` · `Capture-Console.ps1` A8 과 같은 규율).

    # 끝에 복원 정보 폴더를 지운다 — **그것이 시연을 지키는 자리다**

    메뉴는 `%PROGRAMDATA%\remedy` 의 회차를 읽어 묶음 C 를 낸다. 이 검사가
    남긴 회차를 그대로 두면, 시연 1단계에서 사람이 데모 폴더의 `remedy.exe` 를
    인자 없이 눌렀을 때 **꾸러미가 없어도 메뉴가 열린다** (`guided::run` 의
    `found.is_empty()` 갈래). 시연은 `--state-dir .\state` 를 주므로 그 폴더를
    쓰지 않지만, **인자 없는 호출만은 기본 폴더를 본다.**

    그래서 지우고, 지운 뒤 `guest\Verify-DoubleClick.ps1` 로 **데모 폴더의
    인자 없는 화면이 진짜 콘솔에서도 사용법인지** 다시 잰다. 그것이 §3-00 의
    불변식을 라이브 시연 조건에서 재는 유일한 자리다.

.PARAMETER Package
    **이미 서명된 꾸러미 폴더**(`remedy.exe` 와 `plugins\<이름>\plugin.yaml`)의
    호스트 경로. 주면 임시 키쌍 · 앵커 박은 빌드 · 서명 · `package` 를 **하나도
    하지 않고** 그 폴더를 그대로 배포한다 — 배포 잡이 지어 Release 에 올린 것을
    내려받아 재는 자리(기준 5(c))가 여기다. `-Prepare` 와 함께 주면 시연 폴더의
    `remedy.exe` 도 그 꾸러미의 것으로 세운다 — **`-ReinfectOnly` 는 예외다**:
    그쪽은 배포를 건너뛰므로 시연 폴더는 앞 회차의 것이 그대로 남고, 4번 판정은
    그 파일을 잰다. 그 폴더까지 이 꾸러미로 재려면 시연 게이트를
    `-Bin <그 꾸러미>\remedy.exe` 로 먼저 돌려 둔다.

.PARAMETER Prepare
    `New-DemoMachine.ps1` 을 먼저 돌려 기계를 감염 상태로 세운다. 주지 않으면
    **지금 상태 그대로** 잰다 (감염이 없으면 탐지가 0 을 내고 판정이 빨개진다).

.PARAMETER ReinfectOnly
    `-Prepare` 와 함께. 스냅샷으로 되돌리지 않고 감염만 다시 세운다 (몇 초).

.PARAMETER PhpZip
    `-Prepare` 와 함께. PHP for Windows zip 의 호스트 경로 — 10단계 점검의
    *취약* 화면을 함께 보려면 준다.

.EXAMPLE
    .\Invoke-MenuVerify.ps1 -Prepare -ReinfectOnly
    .\Invoke-MenuVerify.ps1 -Build -Prepare -PhpZip D:\dl\php-8.2.35-1-nts-Win32-vs16-x64.zip
    .\Invoke-MenuVerify.ps1 -Package <내려받아 푼 꾸러미> -Prepare -ReinfectOnly   # 기준 5(c)
#>
[CmdletBinding()]
param(
    [string] $VmAddress,
    [pscredential] $Credential,
    [string] $LabRoot = "C:\remedy-lab",
    [switch] $Build,
    [string] $Package,
    [switch] $Prepare,
    [switch] $ReinfectOnly,
    [string] $PhpZip,
    [string] $Snapshot,
    [string] $Vmx
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
. (Join-Path $PSScriptRoot "VmSession.ps1")

# 랩 값 — 주어지지 않으면 `.cargo/windows_lab.yml` 에서 읽고, 없으면 멈춘다.
$VmAddress = Resolve-LabValue $VmAddress 'windows_lab' 'windows_lab.network.ip' 'VmAddress'
$Vmx       = Resolve-LabValue $Vmx 'windows_lab' 'windows_lab.identity.vmx' 'Vmx'
$Snapshot  = Resolve-LabValue $Snapshot 'windows_lab' 'windows_lab.snapshots.current' 'Snapshot'

$triple  = "x86_64-pc-windows-msvc"
$binPath = Join-Path $repoRoot "target\$triple\release\remedy.exe"
$runTag  = "menu-" + (Get-Date -Format "yyyyMMdd-HHmmss")
$hostOut = Join-Path $repoRoot "testbed\harness\results\$runTag"
New-Item -ItemType Directory -Force $hostOut | Out-Null

# 이 흐름이 거는 것 — 판정표의 차례와 같다.
$checks = New-Object System.Collections.Generic.List[object]
function Add-Check {
    param([string] $Step, [string] $What, [bool] $Ok, [string] $Evidence)
    $checks.Add([pscustomobject]@{ Step = $Step; What = $What; Ok = $Ok; Evidence = $Evidence })
    $line = ("$Step $What").PadRight(54) + $Evidence
    if ($Ok) { Write-Ok $line }
    else { Write-Host ("    실패 " + $line) -ForegroundColor Red }
}

# **빌드보다 먼저 거른다.** 뒤에 두면 쓸모없는 release 빌드가 한 번 돌고 나서야
# 멈춘다 — 그 빌드는 공유 산출물을 다시 쓴다.
if ($Package -and $Build) { throw "-Package 와 -Build 는 함께 줄 수 없다 — 주어진 꾸러미를 재는 자리다." }

# ── 1. 기계 준비 ────────────────────────────────────────────────────
if ($Prepare) {
    Write-Step "시연 기계 준비 (New-DemoMachine)"
    # **해시테이블로 스플랫한다 — 배열이 아니다.** `@배열` 은 값을 **위치
    # 인자로만** 넘기므로 `@("-Vmx", $Vmx)` 의 `-Vmx` 가 이름이 아니라 값이
    # 되고, 위치가 바닥나면 *"positional parameter cannot be found"* 로 죽는다
    # (2026-10-29 에 첫 회차가 그렇게 섰다). `Invoke-DemoVerify.ps1` 이 쓰는
    # 모양이 이것이다.
    $prep = @{ VmAddress = $VmAddress; LabRoot = $LabRoot; Snapshot = $Snapshot; Vmx = $Vmx }
    if ($Build) { $prep.Build = $true }
    # **같은 바이너리를 두 폴더에 둔다.** 시연 1단계(4번 판정)는 데모 폴더의
    # `remedy.exe` 를 인자 없이 부르므로, 꾸러미만 바꾸면 그 자리는 여전히
    # 저장소 산출물을 재게 된다. `-ReinfectOnly` 는 배포 단계를 지나지 않으므로
    # 이 값이 쓰이지 않는다 — 그때 그 폴더는 앞 회차의 것이다.
    if ($Package) { $prep.Bin = (Join-Path (Resolve-Path $Package).Path "remedy.exe") }
    if ($Credential) { $prep.Credential = $Credential }
    if ($PhpZip) { $prep.PhpZip = $PhpZip }
    if ($ReinfectOnly) { $prep.ReinfectOnly = $true; $prep.NoRevert = $true }
    # **종료 코드를 보지 않는다.** `New-DemoMachine.ps1` 은 `exit` 로 끝나지
    # 않으므로 `$LASTEXITCODE` 에는 그 안에서 마지막으로 돈 네이티브 명령의 값이
    # 남는다 — 그것을 판정에 쓰면 멀쩡한 준비를 실패로 읽는다. 준비가 어긋나면
    # 그 스크립트가 `throw` 하고 `Stop` 아래에서 여기까지 올라온다.
    & (Join-Path $PSScriptRoot "New-DemoMachine.ps1") @prep
} elseif ($Build) {
    Write-Step "빌드 (release)"
    Push-Location $repoRoot
    try {
        Invoke-CargoBuild "remedy.exe" @("build", "--release", "--target", $triple, "-p", "remedy-cli")
    } finally { Pop-Location }
}
if (-not $Package) {
    if (-not (Test-Path $binPath)) { throw "산출물이 없다: $binPath`n -Build 를 줄 것." }
    $unanchoredHash = (Get-FileHash $binPath -Algorithm SHA256).Hash
}

# ── 2. 꾸러미 — 주어진 것을 쓰거나, 임시 키로 조립한다 ──────────────
#
# **개인키는 회차마다 새로 만들고 끝나면 버린다** (P10 과 같은 방식). 저장소에도
# 랩에도 남기지 않는다. `-Package` 는 그 일을 **아예 하지 않는다** — 배포 잡이
# 지어 올린 꾸러미를 내려받아 그대로 재는 자리라, 여기서 짓는 순간 재는 대상이
# 그 파일이 아니게 된다.
$gStage  = Join-Path $env:TEMP ("remedy-menu-" + (Get-Date -Format "yyyyMMddHHmmss"))
$relBak  = "$gStage\remedy-unanchored.exe"
# 공유 산출물을 되돌렸는가 — 앵커 빌드를 시작할 때 거짓이 되고, 빌드를 감싼 `finally` 가 다시 정한다.
$restored = $true
$savedPw = $env:REMEDY_SIGN_PASSWORD
$session = $null
$pkgSource = $null
# 목록 넷(기준 5(b))을 재는가 — 일회용 키로 목록을 둔 회차에서만 참이다.
$lists = $false
# 찾기만 하는 실험 룰 — 일회용 키로 서명한 회차에서만 있다(모두 검사만 · 탐지만 메뉴).
$extraDir = $null
# 디스크 전체를 걷는 룰(배포 룰 Log4j 점검) — 같은 회차에서만 있다(빠른 검사 · 정밀 검사).
$diskDir = $null
try {
    New-Item -ItemType Directory -Force $gStage | Out-Null
    if ($Package) {
        Write-Step "주어진 꾸러미를 그대로 쓴다 — 짓지도 서명하지도 않는다"
        $pkgSource = (Resolve-Path $Package).Path
        $pkgExe = Join-Path $pkgSource "remedy.exe"
        if (-not (Test-Path $pkgExe)) { throw "꾸러미에 remedy.exe 가 없다: $pkgSource" }
        Add-Check "0" "주어진 꾸러미를 그대로 배포한다 (짓지 않았다)" $true `
                  ((Get-FileHash $pkgExe -Algorithm SHA256).Hash.Substring(0, 12))
    } else {
        Write-Step "서명된 꾸러미 조립 — 임시 키 · 앵커 박은 빌드"
        $pkgSource = "$gStage\pkg"
        # `sign keygen` 은 암호가 없으면 TTY 를 기다린다 — 0바이트 파일만 남아
        # 빌드 지연처럼 보인다. 그래서 반드시 준다.
        $env:REMEDY_SIGN_PASSWORD = "menu-verify-ephemeral"
        Push-Location $repoRoot
        try {
            & cargo run -q -p xtask -- sign keygen `
                --public-key "$gStage\pub.key" --secret-key "$gStage\sec.key" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "키 생성 실패" }
            # 앵커는 공개키 파일의 base64 줄이다. 첫 줄은 주석이다.
            $anchor = (Get-Content "$gStage\pub.key")[1].Trim()
            Write-Ok "임시 키쌍"

            $hadBin = Test-Path -LiteralPath $binPath
            Copy-Item $binPath $relBak -Force
            $restored = $false
            $env:REMEDY_TRUST_ANCHOR = $anchor
            try {
                Invoke-CargoBuild "앵커 박은 remedy.exe" @("build", "-q", "--release",
                    "--target", $triple, "-p", "remedy-cli")
                Copy-Item $binPath "$gStage\remedy.exe" -Force
            } finally {
                $env:REMEDY_TRUST_ANCHOR = $null
                # **곧바로 되돌린다 — 실패해도.** 이 자리가 시연 1단계를 지킨다(`VmSession.ps1` 의 `Restore-SharedBin`).
                $restored = Restore-SharedBin -Bin $binPath -Backup $relBak -HadBin $hadBin -RepoRoot $repoRoot
            }
            if (-not $restored) { throw "공유 release 실행 파일을 되돌리지 못했다 — 앵커 박은 판이 남았을 수 있다: $binPath" }
            Write-Ok "앵커 박은 바이너리 (공유 산출물은 되돌렸다)"

            Copy-Item (Join-Path $repoRoot "plugins\evilai-locust") "$gStage\evilai-locust" -Recurse -Force
            & cargo run -q -p xtask -- sign plugin --dir "$gStage\evilai-locust" `
                --secret-key "$gStage\sec.key" --signed-at "2026-10-29T00:00:00Z" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "플러그인 서명 실패" }
            & cargo run -q -p xtask -- package --plugin "$gStage\evilai-locust" `
                --bin "$gStage\remedy.exe" --out "$pkgSource" --public-key "$gStage\pub.key" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "꾸러미 만들기 실패" }
            Write-Ok "서명 · package"

            # 목록 둘 — **같은 일회용 키**로 서명해 실행 파일 옆에 둔다(기준 5(b) 의 목록 넷).
            # 내용은 이 기계에 없는 해시 · 쓰지 않는 플러그인이라 반입해도 뒤의 작업을 바꾸지
            # 않는다. `-Package` 회차는 만들지 않는다 — 배포 키로 서명한 허용 목록은 모든 고객
            # 기계에서 탐지를 끌 수 있는 물건이다.
            $utf8 = New-Object System.Text.UTF8Encoding($false)
            $sha = [System.Security.Cryptography.SHA256]::Create()
            $noSuch = ([BitConverter]::ToString($sha.ComputeHash(
                [System.Text.Encoding]::UTF8.GetBytes("remedy-lab menu allowlist - no such file")))).Replace("-", "").ToLower()
            [System.IO.File]::WriteAllText("$gStage\allow.json",
                ('[{"sha256":"' + $noSuch + '","reason":"랩 메뉴 시험 — 이 기계에 없는 파일"}]'), $utf8)
            [System.IO.File]::WriteAllText("$gStage\revoke.json",
                '[{"plugin":"remedy-lab-unused","below":"0.0.1","reason":"랩 메뉴 시험 — 쓰지 않는 플러그인"}]', $utf8)
            & cargo run -q -p xtask -- sign allowlist --entries "$gStage\allow.json" --serial 1 `
                --issued "2026-11-06T00:00:00Z" --secret-key "$gStage\sec.key" `
                --out "$pkgSource\menu-allowlist.signed" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "허용 목록 서명 실패" }
            & cargo run -q -p xtask -- sign revocations --entries "$gStage\revoke.json" --serial 1 `
                --issued "2026-11-06T00:00:00Z" --secret-key "$gStage\sec.key" `
                --out "$pkgSource\menu-revocations.signed" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "폐기 목록 서명 실패" }
            $lists = $true
            Write-Ok "목록 둘 (허용 · 폐기 — 같은 일회용 키)"

            # 찾기만 하는 실험 룰 — EvilAI 룰에서 remediate 절을 빼고 id · 이름만 바꾼 것을 **같은
            # 일회용 키**로 서명한다(목표 remedy_출시_20261111 기준 3 · 4). 같은 것을 보므로 감염된
            # 기계에서 둘 다 찾는다. 꾸러미에는 넣지 않는다 — 게스트가 그 두 단계 동안만 둔다.
            $extraDir = "$gStage\remedy-lab-evilai-check"
            New-DetectOnlyLabRule -Source (Join-Path $repoRoot "plugins\evilai-locust") -Out $extraDir
            & cargo run -q -p xtask -- sign plugin --dir $extraDir `
                --secret-key "$gStage\sec.key" --signed-at "2026-11-06T00:00:00Z" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "실험 룰 서명 실패" }
            Write-Ok "찾기만 하는 실험 룰 (EvilAI 룰 - remediate · 같은 일회용 키)"

            # 디스크 전체를 걷는 룰 — 배포 룰 Log4j 점검을 **같은 일회용 키**로 서명한다(목표 remedy_기본검사_룰관리 ①②).
            # 그 룰이 함께 들면 고르는 화면 맨 위가 둘(1 빠른 검사 · 2 정밀 검사)이 된다. 게스트가 실험 룰과 같은 단계
            # 동안만 둔다.
            $diskDir = "$gStage\log4j-check"
            Copy-Item (Join-Path $repoRoot "plugins\log4j-check") $diskDir -Recurse -Force
            & cargo run -q -p xtask -- sign plugin --dir $diskDir `
                --secret-key "$gStage\sec.key" --signed-at "2026-11-06T00:00:00Z" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "디스크 전체 룰 서명 실패" }
            Write-Ok "디스크 전체를 걷는 룰 (Log4j 점검 · 같은 일회용 키)"
        } finally { Pop-Location }

        $nowHash = (Get-FileHash $binPath -Algorithm SHA256).Hash
        Add-Check "0" "공유 릴리스 산출물이 앵커 전과 같다" ($nowHash -eq $unanchoredHash) $nowHash.Substring(0, 12)
    }

    # ── 3. 배포 ─────────────────────────────────────────────────────
    $session = Connect-LabVm -VmAddress $VmAddress -Credential $Credential

    Write-Step "배포 — 꾸러미와 게스트 스크립트"
    # **폴더가 실제로 사라질 때까지 기다린다.** 앞 회차가 띄운 `remedy.exe` 가
    # 남아 있으면 `Remove-Item` 은 조용히 실패하고(`SilentlyContinue`) 곧바로
    # 이어지는 `Copy-Item` 이 *"다른 프로세스가 사용 중"* 으로 죽는다
    # (2026-10-29 실측). 지우는 것과 복사하는 것이 다른 호출이라 그 사이를
    # 확인하지 않으면 회차마다 흔들린다.
    $wipe = Invoke-Command -Session $session -ArgumentList $LabRoot -ScriptBlock {
        param($lab)
        $killed = @(Get-Process remedy -ErrorAction SilentlyContinue)
        foreach ($p in $killed) { try { $p.Kill() } catch { } }
        New-Item -ItemType Directory -Force "$lab\scripts" | Out-Null
        $until = (Get-Date).AddSeconds(20)
        while ((Get-Date) -lt $until) {
            Remove-Item "$lab\menu" -Recurse -Force -ErrorAction SilentlyContinue
            if (-not (Test-Path "$lab\menu")) { break }
            Start-Sleep -Milliseconds 500
        }
        [pscustomobject]@{ Killed = $killed.Count; Gone = (-not (Test-Path "$lab\menu")) }
    }
    if (-not $wipe.Gone) { throw "앞 회차의 꾸러미를 치우지 못했다: $LabRoot\menu (남은 remedy $($wipe.Killed)개를 끊었다)" }
    if ($wipe.Killed -gt 0) { Write-Warn "앞 회차가 띄운 remedy.exe $($wipe.Killed)개를 끊었다" }
    Copy-Item $pkgSource -Destination "$LabRoot\menu" -ToSession $session -Recurse -Force
    if ($extraDir) {
        Invoke-Command -Session $session -ArgumentList $LabRoot -ScriptBlock {
            param($lab)
            Remove-Item "$lab\menu-extra" -Recurse -Force -ErrorAction SilentlyContinue
            New-Item -ItemType Directory -Force "$lab\menu-extra" | Out-Null
        }
        Copy-Item $extraDir -Destination "$LabRoot\menu-extra" -ToSession $session -Recurse -Force
        if ($diskDir) {
            Copy-Item $diskDir -Destination "$LabRoot\menu-extra" -ToSession $session -Recurse -Force
        }
    }
    $guestDir = Join-Path (Split-Path -Parent $PSScriptRoot) "guest"
    foreach ($s in @("Verify-Menu.ps1", "Verify-DoubleClick.ps1")) {
        Copy-GuestFile -Session $session -Source (Join-Path $guestDir $s) `
                       -Destination "$LabRoot\scripts\$s"
    }

    # 꾸러미가 메뉴를 열 모양인지 **게스트에서** 확인한다. 여기서 틀리면
    # 뒤의 전부가 "사용법" 을 재게 된다.
    $shape = Invoke-Command -Session $session -ArgumentList $LabRoot -ScriptBlock {
        param($lab)
        [pscustomobject]@{
            Exe    = (Test-Path "$lab\menu\remedy.exe")
            # 데이터 룰(`kind: data` · 코어 1.12.0)은 꾸러미에 들지만 검사 항목이 아니라 메뉴에 서지 않는다 — 세지 않는다.
            Plugin = @(Get-ChildItem "$lab\menu\plugins" -Filter plugin.yaml -Recurse -ErrorAction SilentlyContinue |
                       Where-Object { -not (Select-String -LiteralPath $_.FullName -Pattern '^kind: data' -Quiet) }).Count
            Root   = @(Get-ChildItem "$lab\menu" -File | Select-Object -ExpandProperty Name) -join ","
        }
    }
    Add-Check "0" "꾸러미가 탐색 두 자리 가운데 하나다" ($shape.Exe -and $shape.Plugin -ge 1) `
              "plugin.yaml $($shape.Plugin)개 · 루트 $($shape.Root)"

    # 복원 정보 폴더를 **먼저 비운다** — 앞 회차의 회차가 남아 있으면 묶음 C 의
    # 고를 거리가 둘이 되고, 그러면 하위 화면에서 `1` 을 누른 것이 무엇인지
    # 모른다.
    Write-Step "복원 정보 폴더 비우기 (앞 회차의 흔적을 빼고 센다)"
    $cleared = Invoke-Command -Session $session -ScriptBlock {
        $d = Join-Path $env:PROGRAMDATA "remedy"
        $had = @(Get-ChildItem (Join-Path $d "quarantine") -Filter *.rq -ErrorAction SilentlyContinue).Count
        # 잠긴 폴더라도 이 세션은 관리자다.
        Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue
        [pscustomobject]@{ Had = $had; Gone = (-not (Test-Path $d)) }
    }
    Add-Check "0" "복원 정보 폴더가 비어 있다" $cleared.Gone "앞 회차 $($cleared.Had)건 지움"

    # ── 4. 메뉴를 실제로 눌러 본다 ──────────────────────────────────
    Write-Step "진짜 콘솔에서 메뉴 번호를 누른다 (작업 열일곱 · 목록이 있으면 스물하나)"
    $payloadDir = Invoke-Command -Session $session -ScriptBlock {
        Join-Path $env:LOCALAPPDATA "Programs\MicrosoftResourcesAgentV12-we9i6"
    }
    $guestArgs = @("-Bin", "$LabRoot\menu\remedy.exe",
                   "-PayloadDir", $payloadDir,
                   "-OutFile", "$LabRoot\menu-result.json",
                   "-TranscriptFile", "$LabRoot\menu-screens.txt")
    if ($lists) { $guestArgs += "-Lists" }
    # **값을 괄호로 묶는다** — PowerShell 은 쉼표를 `+` 보다 먼저 묶어, 묶지 않으면 경로가
    # 두 인자로 갈라진다(2026-11-06 첫 회차: 떨어진 폴더 이름이 게스트의 `$Lead` 로 붙었다).
    if ($extraDir) { $guestArgs += @("-Extra", (Join-Path "$LabRoot\menu-extra" (Split-Path -Leaf $extraDir))) }
    if ($diskDir) { $guestArgs += @("-Disk", (Join-Path "$LabRoot\menu-extra" (Split-Path -Leaf $diskDir))) }
    # 룰이 여럿인 꾸러미(1.3.0 부터 Windows 배포본 — EvilAI 와 점검 셋)는 고르는 화면부터 선다.
    # 아래 작업은 EvilAI 감염을 다루므로 그 룰을 고른다 — 번호는 게스트가 화면에서 읽는다.
    if ($shape.Plugin -gt 1) { $guestArgs += @("-Pick", "EvilAI") }
    $rc = Invoke-GuestScript -Session $session -Root $LabRoot -ScriptName "Verify-Menu.ps1" `
            -Arguments $guestArgs -PassThruExitCode
    if ($rc -ne 0) { Write-Warn "게스트 스크립트 종료 $rc" }

    Copy-Item "$LabRoot\menu-result.json" -Destination (Join-Path $hostOut "menu-result.json") `
              -FromSession $session -Force
    Copy-Item "$LabRoot\menu-screens.txt" -Destination (Join-Path $hostOut "menu-screens.txt") `
              -FromSession $session -Force
    $r = Get-Content (Join-Path $hostOut "menu-result.json") -Raw -Encoding UTF8 | ConvertFrom-Json

    Add-Check "1" "콘솔 stdin 을 붙였다" ($r.console_rc -eq 0) "rc=$($r.console_rc)"
    # 게스트가 중간에 죽으면 **사유를 여기서 읽는다.** 그러지 않으면 호스트에
    # `NativeCommandError` 한 줄만 남고 어디서 죽었는지 모른다.
    if ($r.error) { Write-Warn "게스트 사유: $($r.error)" }
    Add-Check "1" "게스트 스크립트가 끝까지 돌았다" (-not $r.error) `
              "작업 $(@($r.steps).Count)개"
    if ($shape.Plugin -gt 1) {
        Add-Check "1" "룰이 여럿이면 고르는 화면이 먼저 서고 EvilAI 를 고른다" `
                  ($null -ne $r.chooser -and [int]$r.chooser.count -eq $shape.Plugin -and [int]$r.chooser.number -gt 1) `
                  "룰 $($r.chooser.count)개 · EvilAI $($r.chooser.number)번 · plugin.yaml $($shape.Plugin)개"
    }
    Add-Check "1" "메뉴가 떴다" ([bool]$r.probe.shown) "줄 $($r.probe.item_count)개"
    # 목표 remedy_사용자메뉴 기준 1 — 치료 기록이 없는 기계의 첫 화면은 **받은 사람의 일 둘(검사하고
    # 치료하기 · 검사만 하기) + 더 보기 한 줄**이고 까닭을 단 흐린 줄이 없다(v1.2.0 은 열넷 중 다섯이
    # 흐렸다). 더 보기에는 기록 보기 · 프로그램 · 룰 작성자 · 운영자 명령 열다섯이 서고, 못 고르는 줄은
    # 까닭을 단다. 기록이 드는 넷(유지 확인 · 복원 · 신고 · 이어서 하기)은 그 일이 생긴 뒤 아래 작업
    # 단계가 첫 화면에서 찾는다 — 그래서 명령 스무 개의 줄 스물한 개에 전부 닿는다(기준 3).
    $firstRows = [int]$r.probe.item_count + [int]$r.probe.off_count
    $innerRows = [int]$r.probe.author_items + [int]$r.probe.author_off
    Add-Check "1" "첫 화면은 받은 사람의 일 둘 + 더 보기 한 줄이다 (흐린 줄 0)" `
              ($firstRows -eq 3 -and $r.probe.off_count -eq 0 -and $r.probe.author_no -eq 3) `
              "고를 수 있는 줄 $($r.probe.item_count) · 까닭과 함께 $($r.probe.off_count) · 더 보기 $($r.probe.author_no)번"
    Add-Check "1" "더 보기에 열다섯 줄이 선다 (못 고르는 것은 까닭과 함께)" `
              ($innerRows -eq 15) `
              "더 보기 — 고를 수 있는 줄 $($r.probe.author_items) · 까닭과 함께 $($r.probe.author_off)"
    Add-Check "1" "더 보기의 0 은 메뉴로 돌아온다" ([bool]$r.probe.author_back -and $r.probe.author_exit -eq 0) `
              "exit=$($r.probe.author_exit)"
    # 그만두기는 창을 붙잡지 않는다 — 끝내기를 고른 것이다(목표 remedy_제품화 기준 4 · 2026-11-05).
    # 사용법 화면(꾸러미 없음)은 여전히 붙잡는다 — 그것은 아래 4단계의 데모 폴더가 잰다.
    Add-Check "1" "그만두기는 창을 붙잡지 않는다 (끝내기를 고른 것이다)" (-not [bool]$r.probe.held_window) "시간 초과 $($r.probe.timed_out)"
    # 결정 8(2026-10-30) — **사람이 그만둔 것은 0 이다.** 도구가 검사하지 못한
    # `NothingUsable` 은 그대로 5 이고, 치료 승인을 거절한 자리는 그대로 2 다.
    Add-Check "1" "그만두기가 0 으로 끝난다 (사람이 고르지 않았다)" ($r.probe.exit -eq 0) "exit=$($r.probe.exit)"

    # 동반 프로그램이 든 꾸러미(1.4.0 부터 배포본)면 메뉴의 원격 점검이 그것을 띄워야 한다 — 단계가
    # 조용히 빠지는 것도 실패다(고르는 화면에 *네트워크 사용* 줄이 서지 않았다는 뜻이다).
    if (Test-Path (Join-Path $pkgSource "remedy-net")) {
        $n = $r.network
        $nev = $(if ($n) {
            "고르는 화면 $($n.number)번 · exit=$($n.exit) (기대 6) · 알림이 먼저 $($n.told_first) · 주소 물음 $($n.asked) · 결과 파일 $($n.saved) · 메뉴로 돌아옴 $($n.back_menu)"
        } else { "원격 점검 단계가 돌지 않았다" })
        Add-Check "2" "원격 점검이 메뉴에서 remedy-net 을 띄워 끝까지 돈다 (닫힌 포트 → 확인 필요)" `
                  ($null -ne $n -and [bool]$n.ok) $nev
        # 꾸러미에 `network: kex` 룰이 있으면 그 줄도 remedy-net kex 를 띄워 끝까지 돌아야 한다 — 없는 꾸러미에는 이 칸이 없다.
        $kexRuleCount = @(Get-ChildItem -LiteralPath (Join-Path $pkgSource "plugins") -Directory -ErrorAction SilentlyContinue |
                          ForEach-Object { Join-Path $_.FullName "plugin.yaml" } |
                          Where-Object { (Test-Path -LiteralPath $_) -and
                                         (Select-String -LiteralPath $_ -Pattern '^network:\s*kex\s*(#.*)?$' -Quiet) }).Count
        if ($kexRuleCount -gt 0) {
            $kx = $r.network_kex
            $kxev = $(if ($null -eq $kx) { "원격 키 교환 점검 단계가 돌지 않았다" }
                      elseif ([int]$kx.number -le 0) { "고르는 화면에 kex 룰 줄이 없다 (룰 $kexRuleCount 개)" }
                      else { "고르는 화면 $($kx.number)번 · exit=$($kx.exit) (기대 6) · 다 보지 못해 $($kx.incomplete) · 결과 파일 $($kx.saved) · 메뉴로 돌아옴 $($kx.back_menu)" })
            Add-Check "2" "원격 키 교환 점검(kex)이 메뉴에서 remedy-net 을 띄워 끝까지 돈다 (닫힌 포트 → 다 보지 못함)" `
                      ($null -ne $kx -and [bool]$kx.ok) $kxev
        }
    }

    foreach ($s in $r.steps) {
        $ev = "메뉴 $($s.number)번 · exit=$($s.exit) (기대 $($s.expect)) · 메뉴로 돌아옴 $($s.back_menu)"
        if ($s.timed_out) { $ev += " · 시간 초과" }
        Add-Check "2" "$($s.key) 가 메뉴에서 끝까지 돈다" ([bool]$s.ok) $ev
    }

    # 기계가 실제로 바뀌었는가 — 종료 코드만으로는 모른다.
    $treat  = $r.steps | Where-Object { $_.key -eq "치료" }
    $undo   = $r.steps | Where-Object { $_.key -eq "복원" }
    $again  = $r.steps | Where-Object { $_.key -eq "탐지+치료" }
    $detect = $r.steps | Where-Object { $_.key -eq "탐지" }
    if ($detect) {
        $same = ($detect.before.payload -eq $detect.after.payload) -and
                ($detect.before.task -eq $detect.after.task) -and
                ($detect.before.run_key -eq $detect.after.run_key)
        Add-Check "3" "탐지는 아무것도 바꾸지 않는다" $same `
                  "페이로드 $($detect.after.payload) · 작업 $($detect.after.task) · Run $($detect.after.run_key)"
    }
    if ($treat) {
        $gone = (-not $treat.after.payload) -and (-not $treat.after.task) -and (-not $treat.after.run_key)
        Add-Check "3" "치료가 감염 넷을 없앴다" $gone `
                  "페이로드 $($treat.after.payload) · 작업 $($treat.after.task) · Run $($treat.after.run_key) · 예외 $($treat.after.excl)"
    }
    if ($undo) {
        $back = $undo.after.payload -and $undo.after.task -and $undo.after.run_key
        Add-Check "3" "복원이 감염을 되살렸다 (되돌릴 수 있다는 증거)" $back `
                  "페이로드 $($undo.after.payload) · 작업 $($undo.after.task) · Run $($undo.after.run_key)"
    }
    if ($again) {
        $gone2 = (-not $again.after.payload) -and (-not $again.after.task)
        Add-Check "3" "탐지+치료가 다시 없앴다" $gone2 `
                  "페이로드 $($again.after.payload) · 작업 $($again.after.task)"
    }

    # ── 5. 시연 화면이 그대로인가 (라이브 조건) ────────────────────
    #
    # 복원 정보 폴더를 지운 **뒤에** 잰다. 지우지 않으면 데모 폴더에 꾸러미가
    # 없어도 메뉴가 열린다 — 그것이 이 검사가 잡는 회귀다.
    Write-Step "복원 정보 폴더 정리 — 시연 화면을 지킨다"
    $after = Invoke-Command -Session $session -ScriptBlock {
        $d = Join-Path $env:PROGRAMDATA "remedy"
        $runs = @(Get-ChildItem (Join-Path $d "quarantine") -Filter *.rq -ErrorAction SilentlyContinue).Count
        Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue
        [pscustomobject]@{ Runs = $runs; Gone = (-not (Test-Path $d)) }
    }
    Add-Check "4" "검사가 남긴 회차를 치웠다" $after.Gone "회차 $($after.Runs)건 지움"

    $demoExe = "$LabRoot\demo\remedy.exe"
    $hasDemo = Invoke-Command -Session $session -ArgumentList $demoExe -ScriptBlock { param($p) Test-Path $p }
    if ($hasDemo) {
        Write-Step "시연 1단계 — 데모 폴더의 인자 없는 화면 (진짜 콘솔)"
        $rc2 = Invoke-GuestScript -Session $session -Root $LabRoot -ScriptName "Verify-DoubleClick.ps1" `
                -Arguments @("-Bin", $demoExe, "-OutFile", "$LabRoot\demo-dblclick.json") -PassThruExitCode
        if ($rc2 -ne 0) { Write-Warn "게스트 스크립트 종료 $rc2" }
        Copy-Item "$LabRoot\demo-dblclick.json" -Destination (Join-Path $hostOut "demo-dblclick.json") `
                  -FromSession $session -Force
        $d = Get-Content (Join-Path $hostOut "demo-dblclick.json") -Raw -Encoding UTF8 | ConvertFrom-Json
        # **지키는 것은 '메뉴가 아니다' 다.** 1.21.1 까지는 사용법이 늘 떴고 판정도 그것을 봤다 — 1.22.0 부터 배포 빌드
        # (앵커가 박힌 rc · 정식)는 룰 폴더가 없는 자리에서 사용법 20줄 대신 *검사 룰 폴더(plugins)를 … 찾지
        # 못했습니다* 한 줄로 끝난다(압축 파일을 연 채 실행한 사람에게 사용법은 답이 아니다). 앵커 없는 -Build 판은
        # 지금도 사용법이다.
        $notMenu = (([bool]$d.no_args.usage -or [bool]$d.no_args.rules_hint) -and -not [bool]$d.no_args.menu)
        Add-Check "4" "데모 폴더의 인자 없는 화면은 메뉴가 아니다 (사용법 · 룰 폴더 안내)" `
                  ($notMenu -and $d.no_args.exit -eq 0) `
                  "사용법=$($d.no_args.usage) · 안내=$($d.no_args.rules_hint) · 메뉴=$($d.no_args.menu) · exit=$($d.no_args.exit)"
        Add-Check "4" "인자가 있으면 기다리지 않는다 (RunOnce 조건)" `
                  ([bool]$d.with_args.finished_without_input) "exit=$($d.with_args.exit)"
    } else {
        Write-Warn "데모 폴더가 없어 시연 1단계는 재지 않았다 (-Prepare 를 줄 것)"
    }

    # ── 6. 랩에 남기지 않는다 ───────────────────────────────────────
    Write-Step "꾸러미 치우기"
    Invoke-Command -Session $session -ArgumentList $LabRoot -ScriptBlock {
        param($lab)
        Remove-Item "$lab\menu" -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item "$lab\menu-extra" -Recurse -Force -ErrorAction SilentlyContinue
        # 이어 하기가 만든 빈 대상 · 계획(대상은 격리됐고 폴더에는 계획 · 이벤트가 남는다).
        Remove-Item "$lab\resume" -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item "$lab\menu-result.json", "$lab\menu-screens.txt", "$lab\demo-dblclick.json" `
                    -Force -ErrorAction SilentlyContinue
    }
    Write-Ok "서명된 꾸러미를 랩에 남기지 않았다"
} finally {
    # 빌드 뒤 되돌리기가 실패했으면 한 번 더 — 그래도 못 하면 백업이 든 임시 폴더를 남긴다(일회용 비밀키는 지운다).
    if (-not $restored) {
        $restored = Restore-SharedBin -Bin $binPath -Backup $relBak -HadBin $hadBin -RepoRoot $repoRoot
        if (-not $restored) { Write-Bad "공유 release 실행 파일의 백업을 남긴다 — 그 자리에 되돌린다: $relBak" }
    }
    $env:REMEDY_TRUST_ANCHOR = $null
    $env:REMEDY_SIGN_PASSWORD = $savedPw
    if ($restored) { Remove-Item $gStage -Recurse -Force -ErrorAction SilentlyContinue }
    else { Remove-Item "$gStage\sec.key" -Force -ErrorAction SilentlyContinue }
    if ($session) { Remove-PSSession $session }
}

# ── 판정 ────────────────────────────────────────────────────────────
$pass = @($checks | Where-Object { $_.Ok }).Count
$fail = @($checks | Where-Object { -not $_.Ok }).Count
Write-Host ""
Write-Host "판정 $pass/$($checks.Count) · 실패 $fail" -ForegroundColor $(if ($fail -eq 0) { "Green" } else { "Red" })
$checks | Export-Csv -Path (Join-Path $hostOut "checks.csv") -NoTypeInformation -Encoding UTF8
Write-Host "결과: $hostOut"
Write-Host "화면: $(Join-Path $hostOut 'menu-screens.txt')"
if ($fail -ne 0) { exit 1 }
exit 0
